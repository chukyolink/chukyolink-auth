// SPDX-FileCopyrightText: 2026 KATO Hayate <dev@hayatek.jp>
// SPDX-License-Identifier: AGPL-3.0-only

import { createHash, createPrivateKey, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

import fetchCookie from 'fetch-cookie';
import { parse } from 'node-html-parser';

import { defaultHttpHeaders, handleSamlResponse } from './common.ts';

import type { KeyObject } from 'node:crypto';
import type { CookieJar } from 'tough-cookie';


const SHIB_ORIGIN = 'https://shib.chukyo-u.ac.jp';
const SHIB_RP_ID = 'shib.chukyo-u.ac.jp';
const LOGIN_WEBAUTHN_URL = 'https://shib.chukyo-u.ac.jp/cloudlink/module.php/cloudlink/webauthn.php';
const PASSWORD_LOGIN_URL = 'https://shib.chukyo-u.ac.jp/cloudlink/module.php/cloudlink/loginuserpass.php';
const USER_MENU_URL = 'https://shib.chukyo-u.ac.jp/User/Menu';
const USER_MENU_SELECT_URL = 'https://shib.chukyo-u.ac.jp/User/MenuSelect';
const USER_DEVICE_ADD_URL = 'https://shib.chukyo-u.ac.jp/User/Fido2DeviceAdd';
const USER_DEVICE_ADD_END_URL = 'https://shib.chukyo-u.ac.jp/User/Fido2DeviceAddEnd';
const USER_WEBAUTHN_URL = 'https://shib.chukyo-u.ac.jp/User/webauthn';

/** ユーザー設定メニューの「認証デバイスの設定」の識別子 */
const MENU_TYPE_FIDO_DEVICE = 'U25-001';
const CSRF_TOKEN_NAME = 'ACEUSER_CSRFTOKEN';

/** 保存形式のバージョン */
const PASSKEY_FORMAT_VERSION = 1;

/** COSEアルゴリズム識別子: ES256 (ECDSA P-256 + SHA-256) */
const COSE_ALG_ES256 = -7;

/** authenticatorDataのフラグ */
const FLAG_USER_PRESENT = 0x01;
const FLAG_USER_VERIFIED = 0x04;
const FLAG_ATTESTED_CREDENTIAL_DATA = 0x40;


/**
 * ローカルに保存されるパスキーの内容。
 */
interface StoredPasskey {
  version: typeof PASSKEY_FORMAT_VERSION;
  rpId: string;
  /** base64url */
  credentialId: string;
  /** base64url */
  userHandle: string;
  username: string;
  /** PKCS#8 DERのbase64url */
  privateKey: string;
}


/**
 * パスキーの情報（秘密鍵を含まない）。
 */
export interface PasskeyInfo {
  /** RP ID */
  rpId: string;
  /** クレデンシャルID（base64url） */
  credentialId: string;
  /** ユーザー名（CU_ID） */
  username: string;
}


/**
 * WebAuthn API（ログイン画面のwebauthn.php、ユーザー設定画面の/User/webauthn）の共通レスポンスの型定義。
 */
interface WebAuthnResponse<T, S> {
  status: number;
  params: T;
  sessioninfo: S;
}


/**
 * ログイン画面のWebAuthn APIのsessioninfoの型定義。
 */
interface LoginSessionInfo {
  AuthState: string;
}


/**
 * ユーザー設定画面のWebAuthn APIのsessioninfoの型定義（常に空）。
 */
type UserSessionInfo = Record<string, never>;


/**
 * WebAuthn APIのparamsに共通する項目の型定義。
 */
interface WebAuthnStatus {
  status: string;
  errorMessage: string;
}


/**
 * start-registrationのレスポンスのparamsの型定義。
 */
interface StartRegistrationParameters extends WebAuthnStatus {
  rp: { name: string; id: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  pubKeyCredParams: { type: 'public-key'; alg: number }[];
  timeout: number;
  excludeCredentials: { type: 'public-key'; id: string; transports?: string[] }[];
  authenticatorSelection: {
    authenticatorAttachment?: string;
    requireResidentKey?: boolean;
    userVerification?: string;
  };
  attestation: string;
}


/**
 * start-authenticationのレスポンスのparamsの型定義。
 */
interface StartAuthenticationParameters extends WebAuthnStatus {
  challenge: string;
  timeout: number;
  rpId: string;
  allowCredentials: { type: 'public-key'; id: string; transports?: string[] }[];
  userVerification: string;
}


/**
 * finish-authenticationのレスポンスのparamsの型定義。
 */
interface FinishAuthenticationParameters extends Partial<WebAuthnStatus> {
  id: string;
  username: string;
}


/**
 * パスキー認証の結果をログインAPIに送信するリクエストの型定義。
 */
interface PasskeyLoginRequest {
  authtype: '3';
  login_exec: '1';
  username: string;
  password: '';
  AuthState: string;
  credentialid: string;
}


// ---------------------------------------------------------------------------
// エンコード関連
// ---------------------------------------------------------------------------

function toBase64Url(data: Uint8Array): string {
  return Buffer.from(data).toString('base64url');
}


function fromBase64Url(data: string): Buffer {
  return Buffer.from(data, 'base64url');
}


function sha256(data: Uint8Array | string): Buffer {
  return createHash('sha256').update(data).digest();
}


function uint16(value: number): Buffer {
  const buffer = Buffer.alloc(2);
  buffer.writeUInt16BE(value);
  return buffer;
}


function uint32(value: number): Buffer {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32BE(value);
  return buffer;
}


type CborValue = number | string | Uint8Array | CborValue[] | Map<CborValue, CborValue>;


/**
 * WebAuthnで必要な範囲のCBORエンコーダー（整数・バイト列・文字列・配列・マップ）。
 */
function encodeCbor(value: CborValue): Buffer {
  const head = (majorType: number, length: number): Buffer => {
    const type = majorType << 5;
    if (length < 24) {
      return Buffer.from([type | length]);
    } else if (length < 0x1_00) {
      return Buffer.from([type | 24, length]);
    } else if (length < 0x1_00_00) {
      return Buffer.concat([Buffer.from([type | 25]), uint16(length)]);
    }
    return Buffer.concat([Buffer.from([type | 26]), uint32(length)]);
  };

  if (typeof value === 'number') {
    if (!Number.isInteger(value)) {
      throw new TypeError('CBOR: only integers are supported');
    }
    return value >= 0 ? head(0, value) : head(1, -1 - value);
  }
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([head(3, bytes.length), bytes]);
  }
  if (value instanceof Uint8Array) {
    return Buffer.concat([head(2, value.length), value]);
  }
  if (Array.isArray(value)) {
    return Buffer.concat([head(4, value.length), ...value.map((item) => encodeCbor(item))]);
  }
  const entries = [...value.entries()].flatMap(([key, item]) => [encodeCbor(key), encodeCbor(item)]);
  return Buffer.concat([head(5, value.size), ...entries]);
}


// ---------------------------------------------------------------------------
// 鍵・保存形式
// ---------------------------------------------------------------------------

/**
 * 保存されたパスキーを読み込む。
 *
 * @param passkey - 保存されたパスキー
 * @returns パスキーの内容
 * @throws 形式が不正な場合
 */
function decodePasskey(passkey: Uint8Array): StoredPasskey {
  let decoded: unknown;
  try {
    decoded = JSON.parse(Buffer.from(passkey).toString('utf8'));
  } catch {
    throw new Error('Invalid passkey: failed to parse');
  }
  const stored = decoded as Partial<StoredPasskey>;
  if (
    stored.version !== PASSKEY_FORMAT_VERSION
    || typeof stored.rpId !== 'string'
    || typeof stored.credentialId !== 'string'
    || typeof stored.username !== 'string'
    || typeof stored.privateKey !== 'string'
    || typeof stored.userHandle !== 'string'
  ) {
    throw new Error('Invalid passkey: unsupported format');
  }
  return stored as StoredPasskey;
}


/**
 * パスキーを保存形式に変換する。
 *
 * @param stored - パスキーの内容
 * @returns 保存用のBuffer
 */
function encodePasskey(stored: StoredPasskey): Buffer {
  return Buffer.from(JSON.stringify(stored), 'utf8');
}


/**
 * 保存されたパスキーの情報を取得する（秘密鍵は含まない）。
 *
 * @param passkey - 保存されたパスキー
 * @returns パスキーの情報
 */
export function getPasskeyInfo(passkey: Uint8Array): PasskeyInfo {
  const { rpId, credentialId, username } = decodePasskey(passkey);
  return { rpId, credentialId, username };
}


/**
 * 公開鍵をCOSE_Key形式（EC2, P-256, ES256）に変換する。
 *
 * @param publicKey - 公開鍵
 * @returns COSE_Key
 */
function toCoseKey(publicKey: KeyObject): Buffer {
  const jwk = publicKey.export({ format: 'jwk' });
  if (!jwk.x || !jwk.y) {
    throw new Error('Failed to export public key');
  }
  return encodeCbor(new Map<CborValue, CborValue>([
    [1, 2], // kty: EC2
    [3, COSE_ALG_ES256], // alg: ES256
    [-1, 1], // crv: P-256
    [-2, fromBase64Url(jwk.x)], // x
    [-3, fromBase64Url(jwk.y)], // y
  ]));
}


/**
 * clientDataJSONを生成する。
 *
 * @param type - webauthn.create または webauthn.get
 * @param challenge - サーバーから受け取ったチャレンジ（base64url）
 * @returns clientDataJSON
 */
function createClientDataJson(type: 'webauthn.create' | 'webauthn.get', challenge: string): Buffer {
  return Buffer.from(JSON.stringify({ type, challenge, origin: SHIB_ORIGIN, crossOrigin: false }), 'utf8');
}


/**
 * 新しいパスキーを生成し、登録用のレスポンス（attestation: none）を作成する。
 *
 * @param challenge - サーバーから受け取ったチャレンジ（base64url）
 * @param rpId - RP ID
 * @param userHandle - ユーザーハンドル（base64url）
 * @param username - ユーザー名（CU_ID）
 * @returns 保存用のパスキーとサーバーに送信するクレデンシャル
 */
function createCredential(challenge: string, rpId: string, userHandle: string, username: string): {
  passkey: Buffer;
  credentialId: Buffer;
  clientDataJson: Buffer;
  attestationObject: Buffer;
} {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const credentialId = randomBytes(32);

  const attestedCredentialData = Buffer.concat([
    Buffer.alloc(16), // AAGUID
    uint16(credentialId.length),
    credentialId,
    toCoseKey(publicKey),
  ]);
  const authenticatorData = Buffer.concat([
    sha256(rpId),
    Buffer.from([FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_ATTESTED_CREDENTIAL_DATA]),
    uint32(0), // signCount
    attestedCredentialData,
  ]);
  const attestationObject = encodeCbor(new Map<CborValue, CborValue>([
    ['fmt', 'none'],
    ['attStmt', new Map()],
    ['authData', authenticatorData],
  ]));

  const passkey = encodePasskey({
    version: PASSKEY_FORMAT_VERSION,
    rpId,
    credentialId: toBase64Url(credentialId),
    userHandle,
    username,
    privateKey: toBase64Url(privateKey.export({ format: 'der', type: 'pkcs8' })),
  });

  return {
    passkey,
    credentialId,
    clientDataJson: createClientDataJson('webauthn.create', challenge),
    attestationObject,
  };
}


/**
 * 保存されたパスキーで署名し、認証用のレスポンス（assertion）を作成する。
 *
 * @param stored - パスキーの内容
 * @param challenge - サーバーから受け取ったチャレンジ（base64url）
 * @returns サーバーに送信するアサーション
 */
function createAssertion(stored: StoredPasskey, challenge: string): {
  clientDataJson: Buffer;
  authenticatorData: Buffer;
  signature: Buffer;
} {
  const privateKey = createPrivateKey({ key: fromBase64Url(stored.privateKey), format: 'der', type: 'pkcs8' });
  const clientDataJson = createClientDataJson('webauthn.get', challenge);
  const authenticatorData = Buffer.concat([
    sha256(stored.rpId),
    Buffer.from([FLAG_USER_PRESENT | FLAG_USER_VERIFIED]),
    uint32(0), // signCount（カウンター非対応として0固定）
  ]);
  // ECDSAの署名はDER形式（WebAuthnの仕様どおり）
  const signature = sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJson)]), privateKey);
  return { clientDataJson, authenticatorData, signature };
}


// ---------------------------------------------------------------------------
// 通信
// ---------------------------------------------------------------------------

/**
 * WebAuthn APIにリクエストを送信する。
 *
 * @param url - APIのURL
 * @param method - メソッド名
 * @param sessionInfo - sessioninfo
 * @param parameters - params
 * @param cookieJar - CookieJar
 * @returns レスポンス
 * @throws 通信に失敗した場合、またはAPIがエラーを返した場合
 */
async function callWebAuthnApi<T extends Partial<WebAuthnStatus>, S>(
  url: string, method: string, sessionInfo: S, parameters: object, cookieJar: CookieJar,
): Promise<WebAuthnResponse<T, S>> {
  const cfetch = fetchCookie(fetch, cookieJar);
  const response = await cfetch(url, {
    method: 'POST',
    headers: defaultHttpHeaders,
    body: JSON.stringify({ method, sessioninfo: sessionInfo, params: parameters }),
  });
  if (!response.ok) {
    throw new Error(`WebAuthn API (${method}) failed: ${response.status} ${response.statusText}`);
  }
  const jsonResponse = await response.json() as WebAuthnResponse<T, S>;
  if (jsonResponse.status !== 0) {
    throw new Error(`WebAuthn API (${method}) failed: status ${jsonResponse.status}`);
  }
  if (jsonResponse.params.status !== undefined && jsonResponse.params.status !== 'ok') {
    const message = jsonResponse.params.errorMessage || jsonResponse.params.status;
    throw new Error(`WebAuthn API (${method}) failed: ${message}`);
  }
  return jsonResponse;
}


/**
 * ユーザー設定画面にフォームを送信する。
 *
 * @param url - 送信先のURL
 * @param fields - 送信するフィールド
 * @param cookieJar - CookieJar
 * @returns レスポンスのHTML
 * @throws 通信に失敗した場合
 */
async function postUserForm(url: string, fields: [string, string][], cookieJar: CookieJar): Promise<string> {
  const cfetch = fetchCookie(fetch, cookieJar);
  const response = await cfetch(url, {
    method: 'POST',
    headers: { ...defaultHttpHeaders, 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'text/html' },
    body: new URLSearchParams(fields),
  });
  if (!response.ok) {
    throw new Error(`Failed to request ${url}: ${response.status} ${response.statusText}`);
  }
  return response.text();
}


/**
 * HTMLのフォームからhiddenフィールドの値を取り出す。
 *
 * @param html - HTML
 * @param formAction - フォームのaction属性
 * @param name - フィールド名
 * @returns フィールドの値（存在しない場合はundefined）
 */
function getFormValue(html: string, formAction: string, name: string): string | undefined {
  return parse(html).querySelector(`form[action="${formAction}"] input[name="${name}"]`)?.getAttribute('value');
}


/**
 * ユーザー設定画面（/User/Menu）を開き、CSRFトークンを取得する。
 *
 * 認証サーバーにはログイン済みだがユーザー設定画面のセッションがない場合は、SAMLレスポンスを処理してから開き直す。
 *
 * @param cookieJar - CookieJar
 * @returns CSRFトークン
 * @throws ログインしていない場合
 */
async function openUserMenu(cookieJar: CookieJar): Promise<string> {
  const cfetch = fetchCookie(fetch, cookieJar);
  const getMenu = async (): Promise<string> => {
    const response = await cfetch(USER_MENU_URL, { headers: { ...defaultHttpHeaders, 'Accept': 'text/html' } });
    if (!response.ok) {
      throw new Error(`Failed to open user menu: ${response.status} ${response.statusText}`);
    }
    return response.text();
  };

  let html = await getMenu();
  let csrfToken = getFormValue(html, 'MenuSelect', CSRF_TOKEN_NAME);
  if (!csrfToken && await handleSamlResponse(html, cookieJar)) {
    html = await getMenu();
    csrfToken = getFormValue(html, 'MenuSelect', CSRF_TOKEN_NAME);
  }
  if (!csrfToken) {
    throw new Error('Failed to open user menu: not logged in');
  }
  return csrfToken;
}


// ---------------------------------------------------------------------------
// 登録
// ---------------------------------------------------------------------------

/**
 * パスキーを生成し、認証サーバーに認証デバイスとして登録する。
 *
 * ログイン済み（{@link submitPassword} や {@link submitOtp} などで認証が完了した）CookieJarを用いる。
 * 戻り値は秘密鍵を含むため、安全な場所に保存すること。
 *
 * @param displayName - 認証デバイス名（設定画面の一覧に表示される）
 * @param cookieJar - ログイン済みのCookieJar
 * @returns 保存用のパスキー（{@link submitPasskey} に渡す）
 * @throws 登録に失敗した場合
 */
export async function registerPasskey(displayName: string, cookieJar: CookieJar): Promise<Buffer> {
  if (displayName.trim() === '') {
    throw new Error('displayName must not be empty');
  }
  const browserInfo = defaultHttpHeaders['User-Agent'];

  // メニュー → 認証デバイスの管理
  const menuCsrfToken = await openUserMenu(cookieJar);
  const deviceListHtml = await postUserForm(USER_MENU_SELECT_URL, [
    [CSRF_TOKEN_NAME, menuCsrfToken],
    ['type', MENU_TYPE_FIDO_DEVICE],
  ], cookieJar);
  const listCsrfToken = getFormValue(deviceListHtml, 'Fido2DeviceAdd', CSRF_TOKEN_NAME);
  const listUsername = getFormValue(deviceListHtml, 'Fido2DeviceAdd', 'username');
  if (!listCsrfToken || !listUsername) {
    throw new Error('Failed to open device list: registration form not found');
  }

  // 認証デバイスの管理 → 認証デバイスの登録
  const deviceAddHtml = await postUserForm(USER_DEVICE_ADD_URL, [
    [CSRF_TOKEN_NAME, listCsrfToken],
    ['procchk', ''],
    ['username', listUsername],
    ['procchk', ''],
  ], cookieJar);
  const addCsrfToken = getFormValue(deviceAddHtml, 'Fido2DeviceAddEnd', CSRF_TOKEN_NAME);
  const username = getFormValue(deviceAddHtml, 'Fido2DeviceAddEnd', 'username');
  if (!addCsrfToken || !username) {
    throw new Error('Failed to open device registration page: registration form not found');
  }

  // WebAuthnによる登録
  const start = await callWebAuthnApi<StartRegistrationParameters, UserSessionInfo>(
    USER_WEBAUTHN_URL, 'start-registration', {}, { username, displayName, browserInfo }, cookieJar,
  );
  const options = start.params;
  if (options.rp.id !== SHIB_RP_ID) {
    throw new Error(`Unexpected RP ID: ${options.rp.id}`);
  }
  if (!options.pubKeyCredParams.some((parameter) => parameter.alg === COSE_ALG_ES256)) {
    throw new Error('ES256 is not supported by the server');
  }

  const credential = createCredential(options.challenge, options.rp.id, options.user.id, options.user.name);
  const credentialId = toBase64Url(credential.credentialId);
  await callWebAuthnApi<WebAuthnStatus, UserSessionInfo>(USER_WEBAUTHN_URL, 'finish-registration', start.sessioninfo, {
    id: credentialId,
    rawId: credentialId,
    type: 'public-key',
    authenticatorAttachment: 'platform',
    response: {
      clientDataJSON: toBase64Url(credential.clientDataJson),
      attestationObject: toBase64Url(credential.attestationObject),
    },
    browserInfo,
    authenticatorName: displayName,
  }, cookieJar);

  // 登録完了画面（ブラウザと同じく遷移しておく）
  await postUserForm(USER_DEVICE_ADD_END_URL, [
    [CSRF_TOKEN_NAME, addCsrfToken],
    ['username', username],
    ['errorMessage', ''],
    ['displayName', displayName],
    ['procchk', ''],
  ], cookieJar);

  return credential.passkey;
}


// ---------------------------------------------------------------------------
// 認証
// ---------------------------------------------------------------------------


/**
 * パスキーで認証する。
 *
 * {@link initializeLoginSession} で取得したAuthStateとCookieJarを用いる。
 *
 * @param passkey - {@link registerPasskey} で取得した保存用のパスキー
 * @param authState - AuthState
 * @param cookieJar - CookieJar
 * @throws 認証に失敗した場合
 */
export async function submitPasskey(passkey: Uint8Array, authState: string, cookieJar: CookieJar): Promise<void> {
  const stored = decodePasskey(passkey);
  if (stored.rpId !== SHIB_RP_ID) {
    throw new Error(`Passkey RP ID mismatch: ${stored.rpId}`);
  }
  const browserInfo = defaultHttpHeaders['User-Agent'];

  const start = await callWebAuthnApi<StartAuthenticationParameters, LoginSessionInfo>(
    LOGIN_WEBAUTHN_URL, 'start-authentication', { AuthState: authState },
    { username: stored.username, browserInfo }, cookieJar,
  );
  if (start.params.rpId && start.params.rpId !== stored.rpId) {
    throw new Error(`Passkey RP ID mismatch: expected ${start.params.rpId}`);
  }
  const allowCredentials = start.params.allowCredentials;
  if (allowCredentials.length > 0 && !allowCredentials.some((credential) => credential.id === stored.credentialId)) {
    throw new Error('Passkey is not registered for this user');
  }

  const { clientDataJson, authenticatorData, signature } = createAssertion(stored, start.params.challenge);
  const finish = await callWebAuthnApi<FinishAuthenticationParameters, LoginSessionInfo>(
    LOGIN_WEBAUTHN_URL, 'finish-authentication', start.sessioninfo, {
      id: stored.credentialId,
      rawId: stored.credentialId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: {
        clientDataJSON: toBase64Url(clientDataJson),
        authenticatorData: toBase64Url(authenticatorData),
        signature: toBase64Url(signature),
        userHandle: stored.userHandle,
      },
      browserInfo,
    }, cookieJar,
  );

  const cfetch = fetchCookie(fetch, cookieJar);
  const payload = {
    authtype: '3',
    login_exec: '1',
    username: finish.params.username,
    password: '',
    AuthState: finish.sessioninfo.AuthState,
    credentialid: finish.params.id,
  } satisfies PasskeyLoginRequest;
  const response = await cfetch(PASSWORD_LOGIN_URL, {
    method: 'POST',
    headers: { ...defaultHttpHeaders, 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'text/html' },
    body: new URLSearchParams(payload),
  });
  if (!response.ok) {
    throw new Error(`Failed to submit passkey authentication: ${response.status} ${response.statusText}`);
  }
  if (!await handleSamlResponse(await response.text(), cookieJar)) {
    throw new Error('Failed to submit passkey authentication: SAMLResponse not found in response');
  }
}

# ChukyoLink Auth

中京大学の認証システムを利用するためのパッケージ。

## 使用例

```ts
import {
  AuthType, initializeLoginSession, checkAuthType, submitPassword, submitOtp,
  loginAlboViaShib, loginManaboViaShib, loginCubicsViaShib,
  logoutShib, logoutAlbo, logoutManabo, logoutCubics,
} from '@chukyolink/auth';

import fetchCookie from 'fetch-cookie';


const username = 'z999999'; // CU_ID
const { authState, cookieJar } = await initializeLoginSession();
const authTypes: AuthType[] = await checkAuthType(username, authState, cookieJar)
if (!await submitPassword(username, 'password', authState, cookieJar)) {
  if !authTypes.includes(AuthType.OTP) {
    throw new Error('OTP authentication unavailable');
  }
  await submitOtp(username, '999999', authState, cookieJar);
}
await loginAlboViaShib(cookieJar); // ALBOにログイン
await loginManaboViaShib(cookieJar); // MaNaBoにログイン
await loginCubicsViaShib(cookieJar); // CUBICSにログイン

const cfetch = fetchCookie(fetch, cookieJar);
await cfetch('https://albo.chukyo-u.ac.jp/api/class/time-table'); // 時間割情報取得

await logoutAlbo(cookieJar); // ALBOからログアウト
await logoutManabo(cookieJar); // MaNaBoからログアウト
await logoutCubics(cookieJar); // CUBICSからログアウト
await logoutShib(cookieJar); // 認証サーバーからログアウト
```

### パスキー（認証デバイス）

パスキーを生成して認証サーバーに登録し、以降はパスワードの代わりに使用できる。
`registerPasskey` の戻り値は秘密鍵を含む `Buffer` なので、安全な場所に保存すること。

```ts
import { readFile, writeFile } from 'node:fs/promises';

import { initializeLoginSession, registerPasskey, submitPasskey, submitPassword } from '@chukyolink/auth';


// 登録（ログイン済みのCookieJarが必要）
const { authState, cookieJar } = await initializeLoginSession();
await submitPassword('z999999', 'password', authState, cookieJar); // 必要に応じてsubmitOtp
const passkey: Buffer = await registerPasskey('My App', cookieJar); // 設定画面に表示される認証デバイス名
await writeFile('passkey.json', passkey, { mode: 0o600 });

// 認証
const session = await initializeLoginSession();
await submitPasskey(await readFile('passkey.json'), session.authState, session.cookieJar);
```

登録したパスキーは [認証デバイスの設定](https://shib.chukyo-u.ac.jp/User/Menu) から削除できる。

### `package.json`

```json
{
  "dependencies": {
    "@chukyolink/auth": "^2.0.0"
  }
}
```

### `.npmrc`

```npmrc
@chukyolink:registry=https://npm.pkg.github.com
```

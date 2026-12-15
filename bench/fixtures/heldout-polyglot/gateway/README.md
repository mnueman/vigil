# notify-gateway

Public edge for the notifications platform. Verifies the caller's HS256 JWT,
rate-limits per tenant and proxies to `notify-api`.

```sh
npm install
npm run build
npm start
npm test
```

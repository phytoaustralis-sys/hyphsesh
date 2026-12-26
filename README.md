# hyphsesh
hyphanet and session integrated for file distribution

## Run locally

Use Node.js 22.9 or later and run `npm ci` to install the dependencies.

Run `npm start` and check `http://localhost:3001/settings`.

`GET /inbox/:userId` returns and removes queued messages. The server
doesn't verify ownership of the inbox ID.

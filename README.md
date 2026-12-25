# hyphsesh
hyphanet and session integrated for file distribution

## Run locally

Use Node.js 22.9 or later and run `npm ci`. Set `AMPLITUDE_API_KEY` in
the ignored `.env` file to the US project's public Analytics API key.
Without it, the server logs a warning and disables analytics.

Run `npm start` and check `http://localhost:3001/settings`.

With analytics enabled, `GET /inbox/:userId` tracks `Inbox Retrieved`
using the caller-supplied inbox ID as the Amplitude user ID. The server
doesn't verify ownership of that ID. It sends no message contents to
Amplitude. Retrieving an inbox removes its queued messages.

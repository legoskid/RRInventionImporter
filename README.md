# RRInventionImporter

Imports inventions exported by RRInventionExporter into a server, using the same calls the game makes when you save an invention.

Needs Python 3.8+ and `requests`.

```
py RRInventionImporter.py --token <token> --folder "C:\path\to\inventions" --nameserver https://localhost:2059 --room-id <a room you own>
```

Anything you leave out is prompted for. `--folder` is a folder of invention folders (or a single one), each with `invention.json`, `api_data.json`, the `.inv`, `image.jpg` and any `.htr`/`.jpg`/`.png` assets.

Optional:

- `--before 2023-01-01`: only import inventions made before this date (for older game builds).
- `--rnsig-key <key>`: the `key` field of the `/connect/token` response, for servers that check `X-RNSIG`. Not needed if the token carries it (`vanadium.key`).
> [!NOTE]
> Non AI slop note. the vanadium server i was testing is selfhosted. And I do have source legally

## What it does per invention

1. Uploads the thumbnail (`/api/images/v4/uploadsaved`).
2. Uploads the `.htr` and image files the `.inv` references, and rewrites those names inside the `.inv`.
3. Uploads the `.inv` (`/upload`, with the new `.htr` names in `References`).
4. Saves it (`/api/inventions/v8/save`, falling back to v9, v7, v6).
5. Sets its tags (`/api/inventions/v1/settags`).

## Things to know

- Imported inventions are private; nothing is published.
- Running it twice on the same folder creates duplicates.
- Links to other inventions are not carried over.
- On HTTP 429 (rate limited) it waits and retries the same request, using the server's `Retry-After` if sent, otherwise 5s doubling up to 5 minutes. After 2 hours of waiting on one request, the run stops.
- Servers may cap daily image uploads. The run stops when the cap is hit.
- Logs go next to the script, rewritten `.inv` files go in `edited/`.

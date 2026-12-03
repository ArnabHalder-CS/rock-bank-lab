# Hints

Rules for using this file: read only the hint for the area you're stuck on.
No hint below contains a payload or a flag — each just tells you *where* to
look and *what class* of bug to think about. Write your own payloads.

| # | Area of the app | Hint |
|---|---|---|
| 1 | Login form | What happens to your input before it reaches the database? Try breaking out of a quoted string. |
| 2 | Login form, after #1 | Once you can break out of the query, can you make it return rows from a *different* table or column than intended? |
| 3 | `/api/accounts/<id>` | You can see your own account. What stops you asking for someone else's `id`? Try changing the number. |
| 4 | Promo code redeem button | What happens if you click "Redeem" more than once *very quickly*, or send two requests at the same instant? |
| 5 | Transfer form | The form only has an "amount" field. Does the server check whether that number is positive? |
| 6 | Support chat | Type something other than plain text into the message box. Does the page escape what you type before showing it to other visitors? |
| 7 | Statement link (`?file=`) | The parameter is a filename. Can you point it somewhere outside the `statements/` folder? |
| 8 | Session cookie | Decode the `session` cookie (it's not encrypted). What format is it in, and what happens if you re-encode it with different content? |
| 9 | Registration form | The form has an "account type" dropdown. Is the server allowed to trust whatever value you send for it? |
| 10 | Anywhere in the site | Check `/robots.txt`. Disallowed doesn't mean protected. |
| 11 | Same idea as #10 | Banks keep backups. Where might an unauthenticated backup file live, and what extension would it have? |
| 12 | Loan eligibility desk | The server fetches a URL *you* choose. What else is reachable from the server's own network that isn't reachable from yours? |
| 13 | Statement import (XML) | XML supports defining custom "entities" near the top of the document. What happens if you define one that points at a local file? |
| 14 | "Remember this device" | Decode the `remember_me` cookie's base64. What Python feature can turn bytes like that back into an object — and what does that feature let you control? |
| 15 | Profile nickname | The greeting is built by inserting your nickname into a template. Try putting template syntax (not just HTML) into the nickname field. |
| 16 | Avatar upload | There's no check on file type. Can the filename itself contain path characters, and where might that let you write outside the uploads folder? |
| 17 | `/api/token` and `/api/me` | Decode the JWT at jwt.io — note the claims. If you knew (or guessed) the signing secret, could you mint your own token with `role: admin`? Where else in this app has a "secret" shown up? |
| 18 | Forgot password | Look at how the reset token is built. Is there anything random/unguessable in it, or only things an attacker could also compute? |

General advice: use Burp Suite or browser dev tools to see every request and
cookie, not just what the page shows you. `curl -v` is your friend for APIs.
sqlmap is useful for #1/#2 once you've found the injection point by hand.

# CardDAV address books

## Connect an account

In the GUI, open **Contacts → CardDAV → + Account**. Enter a label, the
HTTPS address supplied by your provider, your username and an app password
or OAuth access token. Choose **Connect and sync**. The account can use a
different provider from your mail or calendar. A direct address book URL
also works. Use the final HTTPS origin if your provider redirects to
another host. A pasted access token needs to be valid when syncing.

The backend syncs when it starts and every five minutes while running.
**Sync now** requests a refresh. A failed sync leaves the previous directory
available and shows an error on the account. **Disconnect** removes the
local directory and its automatic trust after confirmation. It leaves
the server's cards and individually approved contacts intact.

## Choose how each book affects your inbox

| Mode | What happens to addresses |
| --- | --- |
| Directory only | Browse entries and complete recipients in To, Cc and Bcc. Membership grants no Warm access. |
| Review new contacts (default) | Use **Needs review** to find new senders. **Trust address** approves one email address. **Skip** keeps it available for lookup. |
| Automatically trust | After confirmation, current and future addresses enter Warm unless you have skipped or removed them locally. Only use this for books whose editors you trust. |

Approval applies to one exact address, even if a card lists several.
The local part is case sensitive. A skipped address can be approved later
in review mode. Skip and local removal apply across books in this profile.
Automatic trust ends when the last automatically trusted book containing
the address is disconnected, stops trusting automatically or drops that
address. Editing or merging the local contact makes it independent of
subsequent directory changes.

Newly trusted senders start in FYI with notifications and task creation
off and remote images set to Ask. Existing local contacts keep their names
and settings. Signature checks, accepted aliases and OpenPGP trust remain
independent. A provider changing a card cannot grant these permissions.

## Edit the right copy

**Contacts** manages the local Parr Mail contact and mail settings. Parr Mail
never uploads your local contact list on connection. **+ Synced contact**,
**Edit** and **Delete** inside CardDAV change the provider's address book
and therefore affect other devices. Deletion requires confirmation. The
editor supports display name and email addresses. It keeps other vCard
properties, including phone numbers and UID, on edits. Use the provider's
editor for groups and structured name fields.

If someone else has changed a card, sync and review the latest version
before editing again. If the outcome of a write is uncertain, sync before
retrying to avoid creating another copy.

## TUI controls

Press `s` in Contacts, then `a` to add an account. Use Tab and Shift+Tab
to change fields, F2 to switch authentication type, Enter to save and Esc
to cancel. Navigate the directory with `j` and `k` or the arrow keys.

| Selection | Keys |
| --- | --- |
| Account | `s` sync, `d` disconnect |
| Book | `1` directory, `2` review, `3` automatic, `n` create a synced contact |
| Address in review | `t` trust, `x` skip |
| Card | `e` edit, `d` delete on the server |
| Compose recipient | F1 through F5 insert the matching suggestion |

## Backend behavior

Both clients use the same HTTP API. Read access permits directory lookup.
Write access permits sync, review and card changes. Connecting or
disconnecting an account and changing book modes require admin access.
The directory API omits raw vCards and credentials.

The [shared DAV worker](caldav-sync-isolation.md) discovers the principal,
address book home and collections. It compares ETags, uses WebDAV sync
tokens where available and falls back to a full ETag listing when a token
expires. It requests changed vCards in batches of up to 50. A transaction
commits the directory, tokens and trust changes together. An incomplete
batch cannot advance a token. Creates use `If-None-Match: *`. Edits and
deletes require a strong current ETag and use `If-Match`.

Parr Mail accepts bounded UTF-8 vCard 3.0 and 4.0 data. It ignores unsupported
email values for trust and suggestions, and never follows photo or key URLs.
The raw provider cards are stored in the backend profile. The sync limits
include 128 books per account, 1 MiB per vCard and 64 MiB of changed card
data per sync, subject to the DAV transport and worker limits.

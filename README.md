# gpg.nvim

Transparent GPG encryption/decryption for Neovim. Automatically decrypts `.gpg` files when opened and encrypts them when saved.

## Requirements

- Neovim 0.10+ (uses `vim.system` for binary-safe GPG I/O)
- GnuPG 2.1.12+ installed and configured with a default key
- Optional: [1Password CLI](https://developer.1password.com/docs/cli/) (`op`) to supply the passphrase

## Installation

Using [lazy.nvim](https://github.com/folke/lazy.nvim):

```lua
{
  "dijeferson/gpg.nvim",
  opts = {}
}
```

## Configuration

```lua
require("gpg").setup({
  -- Path to GPG binary (default: "gpg")
  gpg_binary_path = "gpg",
  -- File patterns to treat as GPG encrypted (default: "*.gpg")
  -- Can be a string or array of patterns
  file_patterns = "*.gpg",
  -- GPG recipient for encryption (default: nil, uses --default-recipient-self)
  default_recipient = nil,
  -- Use ASCII armor output (default: false)
  use_armor = false,
  -- Allow the system clipboard while editing an encrypted buffer
  -- (default: false). When false, the 'clipboard' option is disabled inside
  -- encrypted buffers so yanks do not leak decrypted text to the OS
  -- clipboard; it is restored when you leave the buffer.
  allow_clipboard = false,
  -- How to indicate encrypt/decrypt progress (default: "spinner"):
  --   "spinner" - animated spinner via fidget.nvim
  --   "toast"   - a transient vim.notify message
  --   "none"    - nothing (errors are still reported)
  show_progress = "spinner",
  -- How to unlock your secret key when gpg-agent doesn't already have the
  -- passphrase cached (see "Passphrases" below)
  passphrase = {
    source = "prompt",   -- "prompt" | "op" | "pinentry" | function(ctx)
    op_reference = nil,  -- e.g. "op://Private/GPG key/password"
    op_account = nil,    -- 1Password account, if you have several
    op_binary = "op",
    cache_ttl = 0,       -- also keep it in Neovim memory: seconds, 0 = off, -1 = until exit
  },
  -- Centered "Decrypting..." screen in the buffer while it decrypts
  show_loading_screen = true,
  -- Plaintext files that are always saved encrypted (see "Auto-encrypt" below)
  auto_encrypt = {
    patterns = {},           -- e.g. { "~/notes/*.md" }; empty = off
    remove_plaintext = true, -- delete the plaintext once the .gpg is verified
  },
})
```

### Examples

```lua
-- Use GPG2 with a specific recipient
require("gpg").setup({
  gpg_binary_path = "/usr/local/bin/gpg2",
  default_recipient = "me@example.com",
})

-- Handle multiple file extensions with armor
require("gpg").setup({
  file_patterns = { "*.gpg", "*.asc" },
  use_armor = true,
})
```

## Passphrases

gpg.nvim never lets gpg-agent launch its own pinentry (unless you choose
`source = "pinentry"`). A terminal pinentry (`pinentry-curses`/`pinentry-tty`,
the Homebrew default) draws on the same terminal Neovim is using, so the two
fight over the screen and your keystrokes.

Instead, on open:

1. **gpg-agent is asked first, without prompting.** If it still has the
   passphrase cached, the file opens straight away.
2. Otherwise the passphrase comes from `passphrase.source`:
   - `"prompt"` (default): a masked prompt in Neovim's command line
     (3 attempts).
   - `"op"`: `op read <op_reference>` via the 1Password CLI. If that fails,
     you get the prompt instead.
   - a function `function(ctx) return "..." end` (`ctx.file`, `ctx.key`) for
     any other secret store.
   - `"pinentry"`: the old behaviour. Only use it with a GUI pinentry such
     as `pinentry-mac`.
3. The passphrase goes to gpg over **stdin** (`--pinentry-mode loopback
   --passphrase-fd 0`), never on the command line. gpg-agent then caches it,
   so later `nvim file.gpg` runs open without asking until the agent's cache
   expires.

### Open files without ever typing the passphrase

```lua
require("gpg").setup({
  passphrase = {
    source = "op",
    op_reference = "op://Private/GPG key/password",
  },
})
```

Turn on 1Password's app integration (*Settings → Developer → Integrate with
1Password CLI*) so `op` unlocks with Touch ID. A terminal `op signin` can't
work from inside Neovim.

### Caching

Caching is done by gpg-agent, which keeps passphrases only in its own
protected memory, shared by every `nvim` process. Two settings in
`~/.gnupg/gpg-agent.conf` control how long it remembers them:

```
default-cache-ttl 28800   # forget 8h after last use
max-cache-ttl 86400       # forget 24h after it was entered, regardless
```

Then run `gpgconf --reload gpg-agent`. `passphrase.cache_ttl` also keeps the
passphrase in Neovim's memory (useful when gpg-agent's TTL is short). To
forget it, run `:GpgClearCache` (Neovim only) or `:GpgClearCache!` (also
flushes gpg-agent).

## Progress

`show_progress` controls how encrypt/decrypt activity is shown:

| Value       | Behavior                                                        |
|-------------|-----------------------------------------------------------------|
| `"spinner"` | Animated spinner via [fidget.nvim](https://github.com/j-hui/fidget.nvim) (default) |
| `"toast"`   | A transient `vim.notify` message                                |
| `"none"`    | Nothing (errors are still reported)                             |

For `"spinner"`, install and enable **fidget.nvim**; gpg.nvim drives its
progress API (no extra setup needed). If fidget isn't available, it falls
back to a toast. Errors (failed decrypt/encrypt) are always reported via
`vim.notify` regardless of this setting.

Decryption runs asynchronously, so the spinner animates while the file
decrypts on open. Encryption on save is synchronous (for data safety), so its
indicator shows only briefly.

### Loading screen

`show_loading_screen` (default `true`), independent of `show_progress`,
puts an animated message in the middle of the buffer while it decrypts. Its
second line says what it is waiting for: gpg, 1Password, or your
passphrase. If decryption fails, the message explains why and tells you to
run `:e` to try again. It is drawn as virtual text, so it is never part of
the buffer and can't be saved. Files that decrypt instantly (passphrase
cached) open without it flashing.

## Auto-encrypt

To stop secrets in a notes directory from ever reaching disk (or git) in
plaintext, list the files in `auto_encrypt.patterns`:

```lua
require("gpg").setup({
  auto_encrypt = { patterns = { "~/Documents/notes/*.md" } },
})
```

For a matching file, e.g. `~/Documents/notes/alice.md`:

- The buffer gets the same leak protections as a `.gpg` buffer from the
  moment it is opened (no swap, undo file, ShaDa or clipboard).
- `:w` writes **`alice.md.gpg`** (encrypted, `0600`). It never writes
  `alice.md`. The buffer is renamed to `alice.md.gpg`, so later saves and
  re-opens are normal encrypted-file edits.
- If a plaintext `alice.md` already exists (e.g. copied from a template),
  it is deleted once `alice.md.gpg` is verified. The check decrypts the new
  file and compares it with what was saved. If the passphrase isn't cached,
  it instead checks that the file is encrypted to one of your own secret
  keys. If verification fails, the plaintext is kept and you get a warning.
  Set `remove_plaintext = false` to always keep it.
- If `alice.md.gpg` already exists, `:w` refuses, so a stale plaintext copy
  can't overwrite newer encrypted notes. Use `:w!` to overwrite on purpose.

Patterns are autocmd file patterns (`:h file-pattern`), and `~` and `$VARS`
are expanded. Markdown outside the patterns (READMEs in code repos, etc.)
is not touched.

## Workflow

**Decide a file is secret before you start typing, and open it with a `.gpg`
name.** The leak protections (no swap, no undo file, no ShaDa, clipboard off)
only apply to buffers whose name matches your `file_patterns`.

### ✅ Safe flow

```vim
:e secret.txt.gpg     " (or: nvim secret.txt.gpg)
" ...type your secret...
:w                    " encrypted on save; protected the whole time
```

Open the file with its `.gpg` name first. Every protection is active from the
moment the buffer exists, so plaintext never reaches swap or ShaDa.

### ⚠️ Unsafe flow (avoid)

```vim
:enew                 " unnamed / non-.gpg buffer
" ...type your secret...
:saveas secret.gpg    " or  :w secret.gpg
```

The **file is still written encrypted** — but while you were typing, the
buffer was *not* a `.gpg` buffer, so swap and ShaDa were live. Your plaintext
may already have leaked to `~/.local/state/nvim` (verified: it does). Saving
encrypted afterwards cannot scrub what already leaked.

If you do this, the plugin applies protection from the rename onward and
**warns you** that earlier content may have leaked. The remedy for next time
is the safe flow above.

## How It Works

1. **On read**: Locks the buffer/session against plaintext leaks, decrypts content, detects filetype from the underlying filename
2. **On write**: Encrypts content in memory, then writes the ciphertext atomically (temp file + rename) with `0600` permissions

## Security

What the plugin does to keep plaintext off disk:

- **Swap files** disabled for encrypted buffers (`noswapfile`)
- **Persistent undo** disabled for encrypted buffers (`noundofile`)
- **ShaDa** disabled for the session once an encrypted file is opened
  (`shada=`, `shadafile=NONE`). ShaDa otherwise persists registers, search
  and command history, and marks — any of which can capture decrypted
  snippets. This is global, so it is a deliberate
  security-over-convenience tradeoff that only takes effect after you open
  an encrypted file.
- **Backups** disabled (`nobackup`, `nowritebackup`)
- **Modelines** disabled for encrypted buffers, so decrypted content cannot
  execute settings via a planted modeline
- Decrypted content lives only in buffer memory; plaintext is piped to GPG
  over stdin and never written to a temp file
- Writes are **atomic** and the encrypted file is created `0600` from the
  start (never briefly world-readable)
- **Failed decryption locks the buffer** (`nomodifiable`) and blocks writes,
  so a wrong key or corrupted file can never be overwritten with garbage.
  Writes are also refused **while decryption is still running** (e.g. while
  you are being asked for the passphrase), since the buffer is empty then
- Writes check that every byte reached disk before renaming the temp file
  over the original, so a full disk can't leave truncated ciphertext
- The passphrase is passed to gpg on **stdin**, never in argv or the
  environment. It is held in Neovim memory only if you set
  `passphrase.cache_ttl`
- **System clipboard** is disabled inside encrypted buffers by default
  (`allow_clipboard = false`), so a plain `y` doesn't leak decrypted text
  to the OS clipboard, or to clipboard managers that save their history to
  disk. To copy something on purpose, use `"+y`. To keep your normal
  clipboard behaviour, set `allow_clipboard = true`. The first time a plain
  `y` stays inside Neovim, a notification explains this

Things outside the plugin's control — be aware:

- Explicit clipboard registers (`"+`/`"*`) still copy to the system
  clipboard even with `allow_clipboard = false`, since that is a deliberate
  user action.
- The plugin encrypts but does not **sign**, and does not verify signatures
  on decrypt. This is intentional for encryption-at-rest; it is not an
  authenticity guarantee.
- While a file is open, decrypted content exists in Neovim's memory.

## Health Check

Run `:checkhealth gpg` to verify your setup.

## Testing

Requires [plenary.nvim](https://github.com/nvim-lua/plenary.nvim). Run the
suite (also used by CI):

```sh
make test
```

Or invoke it directly:

```sh
nvim --headless --noplugin -u tests/minimal_init.lua \
  -c "PlenaryBustedDirectory tests/ {minimal_init = 'tests/minimal_init.lua'}"
```

Lint and format:

```sh
make lint          # selene
make format        # stylua (in place)
make format-check  # stylua --check
```

## License

MIT

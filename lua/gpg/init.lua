-- gpg.nvim - Transparent GPG encryption/decryption for Neovim
-- Automatically encrypts on save and decrypts on read for .gpg files

local M = {}

--- @class GpgPassphraseConfig
--- @field source "prompt"|"op"|"pinentry"|fun(ctx: table): string|nil Where to get the passphrase
--- @field op_reference string|nil 1Password secret reference, e.g. "op://Private/GPG/password"
--- @field op_account string|nil 1Password account (passed as --account)
--- @field op_binary string Path to the 1Password CLI
--- @field cache_ttl integer Seconds to keep the passphrase in Neovim memory (0 = off, -1 = until exit)

--- @class GpgAutoEncryptConfig
--- @field patterns string|string[] Plaintext files to save encrypted instead (e.g. "~/notes/*.md")
--- @field remove_plaintext boolean Delete the plaintext file once its encrypted copy is verified

--- @class GpgConfig
--- @field gpg_binary_path string Path to GPG binary
--- @field file_patterns string|string[] File patterns for encrypted files
--- @field default_recipient string|nil GPG recipient (nil = default-recipient-self)
--- @field use_armor boolean Use ASCII armor output
--- @field allow_clipboard boolean Allow the system clipboard in encrypted buffers
--- @field show_progress "spinner"|"toast"|"none" How to show encrypt/decrypt progress
--- @field show_loading_screen boolean Centered "Decrypting..." message in the buffer while it decrypts
--- @field passphrase GpgPassphraseConfig How the secret-key passphrase is obtained
--- @field auto_encrypt GpgAutoEncryptConfig Plaintext files that are always saved encrypted
M.config = {
  gpg_binary_path = "gpg",
  file_patterns = "*.gpg",
  default_recipient = nil,
  use_armor = false,
  -- When false (default), the system clipboard ('clipboard' option) is
  -- disabled while you are inside an encrypted buffer, so that yanking
  -- decrypted text does not leak it to the OS clipboard. Set true to keep
  -- your normal clipboard behaviour.
  allow_clipboard = false,
  -- How to indicate encrypt/decrypt progress:
  --   "spinner" - an animated spinner via fidget.nvim (default)
  --   "toast"   - a transient vim.notify message
  --   "none"    - no progress shown (errors are still reported)
  show_progress = "spinner",
  -- Show an animated "Decrypting..." screen in the middle of the buffer
  -- while it is decrypted (and why it failed, if it does). Drawn as
  -- virtual text: it is never part of the file. Independent of show_progress.
  show_loading_screen = true,
  -- How to unlock your secret key. gpg-agent's own cache is always tried
  -- first; these settings only matter when the agent does not have it.
  passphrase = {
    -- "prompt"   - masked prompt inside Neovim (default)
    -- "op"       - read it from 1Password CLI (`op read <op_reference>`),
    --              falling back to the prompt if that fails
    -- "pinentry" - let gpg-agent launch its pinentry (only safe with a GUI
    --              pinentry such as pinentry-mac; a terminal pinentry
    --              fights Neovim for the screen)
    -- function(ctx) -> string|nil - custom provider; ctx = { file, key }
    source = "prompt",
    op_reference = nil,
    op_account = nil,
    op_binary = "op",
    -- Also remember the passphrase in Neovim's memory for this many
    -- seconds: 0 = never (rely on gpg-agent's cache), -1 = until exit.
    cache_ttl = 0,
  },
  -- Plaintext files that must never be written to disk as plaintext. A
  -- matching file (e.g. notes/alice.md) gets the same leak protections as
  -- a .gpg buffer, and `:w` writes notes/alice.md.gpg instead, renames the
  -- buffer to it and (by default) deletes any plaintext copy on disk.
  auto_encrypt = {
    -- Autocmd file patterns; "~" and $VARS are expanded. Empty = disabled.
    -- e.g. { "~/Documents/notes/*.md", "*/journal/*.markdown" }
    patterns = {},
    -- Delete the plaintext file after its encrypted copy was written and
    -- verified to decrypt back to the same content.
    remove_plaintext = true,
  },
}

-- Track setup state to prevent double initialization
local initialized = false

-- Saved value of 'clipboard' while inside an encrypted buffer (nil = not
-- currently overridden). Used to restore the user's setting on BufLeave.
local saved_clipboard = nil

-- The "your yank stayed inside Neovim" hint is shown once per session.
local clipboard_hint_shown = false

-- Cached encryption key id for the default recipient (resolved lazily).
local cached_key_id = nil

local uv = vim.uv or vim.loop

--- Notify with a "gpg.nvim" title. Keep messages short, or split them with
--- "\n": notifier toasts are narrow, and some (snacks.nvim) draw soft-wrapped
--- lines with a gap that shows whatever is underneath.
--- @param msg string
--- @param level integer|nil
local function notify(msg, level)
  vim.notify(msg, level or vim.log.levels.INFO, { title = "gpg.nvim" })
end

--- The most useful line of gpg's stderr: the last human-readable line,
--- without "[GNUPG:]" status lines or the "gpg: " prefix.
--- @param stderr string|nil
--- @return string
local function gpg_error_line(stderr)
  local last = ""
  for line in (stderr or ""):gmatch("[^\n]+") do
    if not line:match("^%[GNUPG:%]") and vim.trim(line) ~= "" then
      last = line
    end
  end
  return vim.trim((last:gsub("^gpg: ", "")))
end

-- GnuPG error codes (low 16 bits of the number in "[GNUPG:] ERROR" lines).
local GPG_ERR_BAD_PASSPHRASE = 11
local GPG_ERR_NO_PIN_ENTRY = 85 -- agent needed a passphrase; pinentry-mode error

local GPG_TIMEOUT_MS = 30000
local OP_TIMEOUT_MS = 120000 -- leaves time to approve with Touch ID / 1Password
local MAX_PROMPT_ATTEMPTS = 3

-- Passphrases remembered in Neovim memory when cache_ttl ~= 0.
-- [key fingerprint or "default"] = { value = string, expires = ms|nil }
local passphrase_cache = {}

-- Only one passphrase acquisition (prompt / 1Password) runs at a time, so
-- opening several encrypted files at once asks once: later waiters retry
-- gpg-agent first, which caches the passphrase after the first success.
local acquire_busy = false
local acquire_queue = {}

-- Per-buffer decrypt generation; a re-read (:e) invalidates older flows.
local decrypt_generation = {}

--- Pinentry mode for gpg calls that must never prompt. "error" makes
--- gpg-agent fail fast instead of launching pinentry on Neovim's terminal
--- (which is what corrupts the screen). nil keeps the agent default.
--- @return string|nil
local function noninteractive_mode()
  if M.config.passphrase.source == "pinentry" then
    return nil
  end
  return "error"
end

--- Build a gpg command line.
--- @param args string[] Operation arguments
--- @param pinentry_mode string|nil "error", "loopback" or nil (agent default)
--- @return string[]
local function gpg_cmd(args, pinentry_mode)
  local cmd = { M.config.gpg_binary_path, "--quiet", "--yes", "--batch", "--no-tty" }
  if pinentry_mode then
    vim.list_extend(cmd, { "--pinentry-mode", pinentry_mode })
  end
  if pinentry_mode == "loopback" then
    -- Passphrase is read from stdin, never from argv (visible in `ps`).
    vim.list_extend(cmd, { "--passphrase-fd", "0" })
  end
  return vim.list_extend(cmd, args)
end

--- Run GPG synchronously, capturing output in a binary-safe way.
--- vim.fn.system() mangles NUL bytes in binary output, which corrupts
--- encrypted data; vim.system() preserves bytes exactly.
--- @param args string[] Arguments to append after the common flags
--- @param stdin string|nil Data to pipe to GPG's stdin
--- @return vim.SystemCompleted result Completed process (code/stdout/stderr)
local function run_gpg(args, stdin)
  return vim.system(gpg_cmd(args, noninteractive_mode()), { stdin = stdin }):wait()
end

--- Start a progress indicator according to config.show_progress:
---   "spinner" -> an animated fidget.nvim progress handle
---   "toast"   -> a one-shot vim.notify message
---   "none"    -> nothing
--- @param message string
--- @return table|nil handle Opaque handle for finish_progress, or nil
local function start_progress(message)
  local mode = M.config.show_progress

  if mode == "spinner" then
    local ok, fidget_progress = pcall(require, "fidget.progress")
    if ok then
      return {
        fidget = fidget_progress.handle.create({
          title = "gpg.nvim",
          message = message,
          lsp_client = { name = "gpg.nvim" }, -- groups it like an LSP task
          percentage = nil, -- indeterminate -> spinner
        }),
      }
    end
    -- fidget not installed: fall back to a toast so there is still feedback.
    vim.notify(message, vim.log.levels.INFO, { title = "gpg.nvim" })
    return nil
  end

  if mode == "toast" then
    vim.notify(message, vim.log.levels.INFO, { title = "gpg.nvim" })
    return nil
  end

  return nil -- "none"
end

--- Finish a progress indicator started with start_progress.
--- @param handle table|nil
local function finish_progress(handle)
  if handle and handle.fidget then
    handle.fidget:finish()
  end
end

--- Resolve a human-readable label for the encryption key, cached.
--- Uses the configured recipient if set, otherwise the default secret key id.
--- @return string label
local function encryption_key_label()
  if M.config.default_recipient then
    return M.config.default_recipient
  end
  if cached_key_id then
    return cached_key_id
  end

  -- Parse the first secret key id from machine-readable output.
  local result = run_gpg({ "--list-secret-keys", "--keyid-format=long", "--with-colons" })
  if result.code == 0 and result.stdout then
    for line in result.stdout:gmatch("[^\n]+") do
      local fields = vim.split(line, ":", { plain = true })
      if fields[1] == "sec" and fields[5] and fields[5] ~= "" then
        cached_key_id = fields[5]
        break
      end
    end
  end

  cached_key_id = cached_key_id or "default key"
  return cached_key_id
end

--- Disable disk persistence that could leak decrypted content.
--- ShaDa stores registers, search/command history and marks; once an
--- encrypted file is opened we stop persisting it for the rest of the
--- session so decrypted snippets never reach disk. ShaDa and backups are
--- global options, so this is a deliberate security-over-convenience
--- tradeoff that takes effect only after you open an encrypted file.
local function disable_disk_persistence()
  vim.opt.shada = ""
  vim.opt.shadafile = "NONE"
  vim.opt.backup = false
  vim.opt.writebackup = false
end

--- Apply per-buffer protections against plaintext leaks.
--- @param protected_from_start boolean True when this runs at buffer
---        creation/read (so the buffer was never edited unprotected).
local function lockdown_buffer(protected_from_start)
  vim.opt_local.swapfile = false -- No swap file (security)
  vim.opt_local.undofile = false -- No persistent undo (security)
  vim.opt_local.modeline = false -- Don't honor modelines in decrypted text
  disable_disk_persistence() -- No ShaDa/backup leaks for this session
  if protected_from_start then
    vim.b.gpg_protected_from_start = true
  end
end

--- Split gpg stderr (run with --status-fd 2) into status info and the
--- human-readable message.
--- @param stderr string|nil
--- @return { need_passphrase: boolean, bad_passphrase: boolean, key: string|nil, recipients: string[], message: string }
local function parse_status(stderr)
  local info = { need_passphrase = false, bad_passphrase = false, key = nil, recipients = {} }
  local human = {}
  for line in (stderr or ""):gmatch("[^\n]+") do
    local status = line:match("^%[GNUPG:%] (.*)$")
    if status then
      local keyword, rest = status:match("^(%S+)%s*(.*)$")
      if keyword == "KEY_CONSIDERED" and not info.key then
        info.key = rest:match("^(%x+)")
      elseif keyword == "ENC_TO" then
        table.insert(info.recipients, rest:match("^(%x+)"))
      elseif keyword == "BAD_PASSPHRASE" then
        info.bad_passphrase = true
      elseif keyword == "ERROR" then
        local code = tonumber(rest:match("^%S+%s+(%d+)"))
        if code then
          code = code % 65536
          if code == GPG_ERR_NO_PIN_ENTRY then
            info.need_passphrase = true
          elseif code == GPG_ERR_BAD_PASSPHRASE then
            info.bad_passphrase = true
          end
        end
      end
    else
      table.insert(human, line)
    end
  end
  info.message = table.concat(human, "\n")
  return info
end

--- Decrypt a GPG-encrypted file synchronously. Never prompts: it succeeds
--- only if gpg-agent can unlock the key without asking.
--- @param file_path string Path to the encrypted file
--- @return string|nil content Decrypted content, or nil on failure
function M.decrypt(file_path)
  -- Skip empty/new files (nothing to decrypt yet)
  if vim.fn.filereadable(file_path) ~= 1 or vim.fn.getfsize(file_path) <= 0 then
    return ""
  end

  -- GPG automatically selects the correct secret key for decryption.
  -- "--" prevents filenames starting with "-" being parsed as options.
  local result = run_gpg({ "--decrypt", "--", file_path })

  if result.code ~= 0 then
    notify("Decryption failed: " .. gpg_error_line(result.stderr), vim.log.levels.ERROR)
    return nil
  end
  return result.stdout or ""
end

--- Encrypt content using GPG
--- @param content string Content to encrypt
--- @return string|nil encrypted Encrypted content, or nil on failure
function M.encrypt(content)
  local args = { "--encrypt" }

  if M.config.use_armor then
    table.insert(args, "--armor")
  end

  if M.config.default_recipient then
    table.insert(args, "--recipient")
    table.insert(args, M.config.default_recipient)
  else
    table.insert(args, "--default-recipient-self")
  end

  local result = run_gpg(args, content)

  if result.code ~= 0 then
    notify("Encryption failed: " .. gpg_error_line(result.stderr), vim.log.levels.ERROR)
    return nil
  end
  return result.stdout
end

--- Forget passphrases remembered in Neovim memory (see passphrase.cache_ttl).
--- gpg-agent keeps its own cache; flush that with `gpgconf --reload gpg-agent`.
function M.clear_passphrase_cache()
  passphrase_cache = {}
end

--- @param key string
--- @return string|nil
local function cache_get(key)
  local entry = passphrase_cache[key]
  if not entry then
    return nil
  end
  if entry.expires and uv.now() >= entry.expires then
    passphrase_cache[key] = nil
    return nil
  end
  return entry.value
end

--- @param key string
--- @param value string
local function cache_put(key, value)
  local ttl = M.config.passphrase.cache_ttl or 0
  if ttl == 0 then
    return
  end
  passphrase_cache[key] = { value = value, expires = ttl > 0 and (uv.now() + ttl * 1000) or nil }
end

--- Run fn once no other passphrase acquisition is in progress.
--- @param fn fun(waited: boolean) Must eventually call release_lock()
local function acquire_lock(fn)
  if acquire_busy then
    table.insert(acquire_queue, fn)
    return
  end
  acquire_busy = true
  fn(false)
end

local function release_lock()
  local next_fn = table.remove(acquire_queue, 1)
  if next_fn then
    vim.schedule(function()
      next_fn(true)
    end)
  else
    acquire_busy = false
  end
end

--- Ask for the passphrase with a masked prompt inside Neovim (no pinentry).
--- @param ctx { file: string, key: string|nil, retry: boolean|nil }
--- @param cb fun(passphrase: string|nil) nil when cancelled
local function prompt_passphrase(ctx, cb)
  local function ask()
    local label = ctx.key and ctx.key:sub(-16) or "default key"
    local msg = string.format(
      "%sPassphrase for %s (key %s): ",
      ctx.retry and "Bad passphrase. " or "",
      vim.fn.fnamemodify(ctx.file, ":t"),
      label
    )
    vim.fn.inputsave()
    local ok, value = pcall(vim.fn.inputsecret, msg)
    vim.fn.inputrestore()
    vim.api.nvim_echo({ { "" } }, false, {}) -- clear the prompt line
    if not ok or type(value) ~= "string" or value == "" then
      cb(nil)
    else
      cb(value)
    end
  end

  -- When started as `nvim file.gpg`, wait for the UI to finish starting up
  -- so the prompt is not drawn over (or lost in) the initial screen.
  if vim.v.vim_did_enter == 0 and #vim.api.nvim_list_uis() > 0 then
    vim.api.nvim_create_autocmd("VimEnter", {
      once = true,
      callback = function()
        vim.schedule(ask)
      end,
    })
  else
    vim.schedule(ask)
  end
end

--- Read the passphrase from 1Password CLI.
--- @param cb fun(passphrase: string|nil, err: string|nil)
local function op_passphrase(cb)
  local p = M.config.passphrase
  if type(p.op_reference) ~= "string" or p.op_reference == "" then
    cb(nil, "passphrase.op_reference is not set")
    return
  end

  local cmd = { p.op_binary or "op", "read" }
  if p.op_account then
    vim.list_extend(cmd, { "--account", p.op_account })
  end
  table.insert(cmd, p.op_reference)

  local ok, err = pcall(
    vim.system,
    cmd,
    { text = true, timeout = OP_TIMEOUT_MS },
    vim.schedule_wrap(function(result)
      if result.code ~= 0 then
        local reason = vim.trim(result.stderr or "")
        if result.code == 124 then
          reason = "timed out"
        end
        cb(nil, reason ~= "" and reason or ("exit " .. result.code))
        return
      end
      local value = (result.stdout or ""):gsub("[\r\n]+$", "")
      if value == "" then
        cb(nil, "empty value")
      else
        cb(value)
      end
    end)
  )
  if not ok then
    cb(nil, tostring(err)) -- e.g. `op` is not installed
  end
end

--- Spawn `gpg --decrypt` asynchronously.
--- @param file_path string
--- @param passphrase string|nil nil = rely on gpg-agent (never prompts)
--- @param cb fun(result: vim.SystemCompleted)
local function spawn_decrypt(file_path, passphrase, cb)
  local mode = passphrase and "loopback" or noninteractive_mode()
  local cmd = gpg_cmd({ "--status-fd", "2", "--decrypt", "--", file_path }, mode)
  local opts = {}
  if passphrase then
    opts.stdin = passphrase .. "\n"
  end
  if mode then
    -- Nothing interactive can happen, so a hang means something is wrong.
    -- (With the agent's own pinentry the user may still be typing.)
    opts.timeout = GPG_TIMEOUT_MS
  end

  local ok, err = pcall(vim.system, cmd, opts, vim.schedule_wrap(cb))
  if not ok then
    vim.schedule(function()
      cb({ code = -1, signal = 0, stdout = "", stderr = tostring(err) })
    end)
  end
end

--- Atomically write data to a file with restrictive permissions.
--- Writes to a temp file in the same directory (created 0600 from the
--- start so ciphertext is never briefly world-readable), then renames it
--- over the target. The rename is atomic on the same filesystem, so the
--- original file is never left truncated if the write is interrupted.
--- @param file_path string Destination path
--- @param data string Data to write
--- @return boolean success
local function atomic_write(file_path, data)
  local tmp_path = file_path .. ".gpgtmp." .. vim.fn.getpid()
  local mode = tonumber("600", 8)

  -- O_WRONLY|O_CREAT|O_TRUNC with mode 0600
  local fd = uv.fs_open(tmp_path, "w", mode)
  if not fd then
    notify("Cannot create a temp file next to " .. vim.fn.fnamemodify(file_path, ":t"), vim.log.levels.ERROR)
    return false
  end

  -- fs_write returns the byte count; a short write (e.g. disk full) must not
  -- be renamed over the original as truncated ciphertext.
  local written, write_err = 0, nil
  while written < #data do
    local n, err = uv.fs_write(fd, data:sub(written + 1), written)
    if not n or n <= 0 then
      write_err = err or "short write"
      break
    end
    written = written + n
  end
  local closed, close_err = uv.fs_close(fd)

  if written < #data or not closed then
    uv.fs_unlink(tmp_path)
    notify("Write failed: " .. tostring(write_err or close_err), vim.log.levels.ERROR)
    return false
  end

  -- Enforce 0600 regardless of the process umask
  uv.fs_chmod(tmp_path, mode)

  -- Atomic replace
  local rename_ok, rename_err = os.rename(tmp_path, file_path)
  if not rename_ok then
    uv.fs_unlink(tmp_path)
    notify("Rename failed: " .. tostring(rename_err), vim.log.levels.ERROR)
    return false
  end

  return true
end

--- Mark a buffer as failed-to-decrypt and lock it down so a later write
--- cannot overwrite the original file with re-encrypted garbage.
--- @param buf integer
local function mark_decrypt_failed(buf)
  vim.b[buf].gpg_decrypt_failed = true
  vim.bo[buf].bin = false
  vim.bo[buf].modifiable = false
  vim.bo[buf].readonly = true
  vim.bo[buf].modified = false
end

--- Place decrypted content into a buffer and restore a normal editing state.
--- @param buf integer
--- @param file_path string Original (encrypted) path, used for filetype
--- @param content string Decrypted text
local function populate_decrypted(buf, file_path, content)
  vim.bo[buf].modifiable = true

  local lines = { "" }
  if content ~= "" then
    lines = vim.split(content, "\n", { plain = true })
    if lines[#lines] == "" then
      table.remove(lines)
    end
  end
  vim.api.nvim_buf_set_lines(buf, 0, -1, false, lines)

  vim.bo[buf].bin = false
  vim.bo[buf].modified = false
  vim.b[buf].gpg_decrypt_failed = false

  -- Set the filetype from the underlying name so the decrypted content is
  -- highlighted (e.g. notes.md.gpg -> markdown); fall back to "gpg".
  local inner_name = vim.fn.fnamemodify(file_path, ":t:r")
  local ft = inner_name ~= "" and vim.filetype.match({ filename = inner_name }) or nil
  vim.bo[buf].filetype = ft or "gpg"

  -- FileType autocmds/ftplugins (e.g. `setlocal swapfile`) just ran on a
  -- buffer that now holds plaintext: re-assert the leak protections.
  vim.bo[buf].swapfile = false
  vim.bo[buf].undofile = false
  vim.bo[buf].modeline = false
end

local loading_ns = vim.api.nvim_create_namespace("gpg_nvim_loading")

-- Braille spinner and nf-fa-lock, built from codepoints so this file stays ASCII.
local SPINNER = vim.tbl_map(vim.fn.nr2char, {
  0x280B,
  0x2819,
  0x2839,
  0x2838,
  0x283C,
  0x2834,
  0x2826,
  0x2827,
  0x2807,
  0x280F,
})
local LOCK = vim.fn.nr2char(0xf023)

-- [buf] = token of the loading screen currently drawn in that buffer.
local active_screens = {}

--- Draw centered lines in the (empty) buffer as virtual text, so they are
--- never part of the buffer content and can never be written to disk.
--- @param buf integer
--- @param lines { [1]: string, [2]: string }[] { text, highlight } per line
local function draw_centered(buf, lines)
  if not vim.api.nvim_buf_is_valid(buf) then
    return
  end
  local win = vim.fn.bufwinid(buf)
  local height = win ~= -1 and vim.api.nvim_win_get_height(win) or vim.o.lines
  local width = win ~= -1 and vim.api.nvim_win_get_width(win) or vim.o.columns

  local virt_lines = {}
  for _ = 1, math.max(0, math.floor((height - #lines) / 2) - 1) do
    table.insert(virt_lines, { { "" } })
  end
  for _, line in ipairs(lines) do
    local pad = math.max(0, math.floor((width - vim.fn.strdisplaywidth(line[1])) / 2))
    table.insert(virt_lines, { { string.rep(" ", pad) }, { line[1], line[2] } })
  end
  vim.api.nvim_buf_set_extmark(buf, loading_ns, 0, 0, {
    id = 1,
    virt_lines = virt_lines,
    virt_lines_leftcol = true, -- center on the whole window, gutter included
  })
end

--- Show an animated "decrypting" screen in the middle of the buffer.
--- @param buf integer
--- @param file_path string
--- @return { stage: fun(text: string), fail: fun(reason: string), stop: fun() }
local function start_loading_screen(buf, file_path)
  local noop = function() end
  if active_screens[buf] then
    active_screens[buf].stop_timer() -- an older flow for this buffer (:e)
  end
  active_screens[buf] = nil
  vim.api.nvim_buf_clear_namespace(buf, loading_ns, 0, -1)
  if not M.config.show_loading_screen then
    return { stage = noop, fail = noop, stop = noop }
  end

  local title = LOCK .. "  " .. vim.fn.fnamemodify(file_path, ":t")
  local stage = "Decrypting..."
  local frame = 1
  local timer = uv.new_timer()

  local function render()
    draw_centered(buf, {
      { SPINNER[frame] .. "  " .. title, "Title" },
      { "" },
      { stage, "Comment" },
    })
  end

  local function stop_timer()
    if timer and not timer:is_closing() then
      timer:stop()
      timer:close()
    end
  end
  local token = { stop_timer = stop_timer }
  active_screens[buf] = token
  local function current()
    return active_screens[buf] == token and vim.api.nvim_buf_is_valid(buf)
  end

  -- First frame after a short delay, so files that decrypt instantly
  -- (passphrase cached) open without a flash of the loading screen.
  timer:start(
    150,
    100,
    vim.schedule_wrap(function()
      if not current() then
        return stop_timer()
      end
      frame = frame % #SPINNER + 1
      render()
    end)
  )

  return {
    stage = function(text)
      stage = text
      if current() then
        render()
      end
    end,
    -- Leave a static explanation instead of a blank, locked buffer.
    fail = function(reason)
      stop_timer()
      if not current() then
        return
      end
      draw_centered(buf, {
        { LOCK .. "  Could not decrypt " .. vim.fn.fnamemodify(file_path, ":t"), "ErrorMsg" },
        { "" },
        { reason, "Comment" },
        { "Run :e to try again", "Comment" },
      })
    end,
    stop = function()
      stop_timer()
      if current() then
        active_screens[buf] = nil
        vim.api.nvim_buf_clear_namespace(buf, loading_ns, 0, -1)
      end
    end,
  }
end

--- Decrypt a file into a buffer asynchronously so opening never blocks the
--- UI. The buffer is locked while GPG runs and populated on completion.
---
--- Flow: try gpg-agent without prompting (succeeds when the passphrase is
--- cached). If a passphrase is needed, get it from the Neovim cache, the
--- configured source (1Password / custom function) or a masked prompt, and
--- hand it to gpg over stdin with --pinentry-mode loopback. gpg-agent then
--- caches it, so the next `nvim file.gpg` opens without asking.
--- @param buf integer Target buffer
--- @param file_path string Path to the encrypted file
local function decrypt_into_buffer_async(buf, file_path)
  -- Hide the raw ciphertext immediately: empty the buffer and lock it so
  -- nothing is shown until decryption completes. Neovim has already read the
  -- encrypted bytes into the buffer, but we clear them in this synchronous
  -- pass (before any redraw), so the ciphertext never becomes visible.
  vim.api.nvim_buf_set_lines(buf, 0, -1, false, {})
  vim.bo[buf].modified = false
  vim.bo[buf].modifiable = false
  -- Blocks BufWriteCmd: writing now would encrypt the empty buffer over
  -- the real file.
  vim.b[buf].gpg_decrypting = true

  local gen = (decrypt_generation[buf] or 0) + 1
  decrypt_generation[buf] = gen

  local progress = start_progress("Decrypting " .. vim.fn.fnamemodify(file_path, ":t"))
  local screen = start_loading_screen(buf, file_path)
  local source = M.config.passphrase.source
  local ctx = { file = file_path, key = nil, retry = false }
  local attempts = 0
  local holding_lock = false
  local finished = false

  local function alive()
    return vim.api.nvim_buf_is_valid(buf) and decrypt_generation[buf] == gen
  end

  --- @param content string|nil Plaintext on success
  --- @param err string|nil Short failure reason (one line)
  --- @param level integer|nil Log level for err
  local function finish(content, err, level)
    if finished then
      return
    end
    finished = true
    finish_progress(progress)
    if holding_lock then
      holding_lock = false
      release_lock()
    end
    if not alive() then
      screen.stop()
      return -- buffer wiped, or re-read by a newer flow that owns its state
    end
    vim.b[buf].gpg_decrypting = false
    if content then
      screen.stop()
      populate_decrypted(buf, file_path, content)
    else
      mark_decrypt_failed(buf)
      err = err or "Decryption failed"
      notify(err .. "\nRun :e to try again.", level or vim.log.levels.ERROR)
      screen.fail(vim.fn.strcharpart(err, 0, 72))
    end
  end

  local function failure_message(result, status)
    if result.code == 124 then
      return "Decryption timed out"
    end
    local line = gpg_error_line(status.message)
    return "Decryption failed: " .. (line ~= "" and line or ("gpg exited with code " .. result.code))
  end

  --- Decrypt with a passphrase; on_bad() runs if gpg rejects it.
  local function try_passphrase(passphrase, on_bad)
    screen.stage("Decrypting...")
    spawn_decrypt(file_path, passphrase, function(result)
      if not alive() then
        return finish()
      end
      if result.code == 0 then
        cache_put(ctx.key or "default", passphrase)
        return finish(result.stdout or "")
      end
      local status = parse_status(result.stderr)
      if status.bad_passphrase then
        return on_bad()
      end
      finish(nil, failure_message(result, status))
    end)
  end

  local function ask()
    if attempts >= MAX_PROMPT_ATTEMPTS then
      return finish(nil, "Too many wrong passphrases")
    end
    attempts = attempts + 1
    screen.stage("Enter your passphrase in the command line")
    prompt_passphrase(ctx, function(passphrase)
      if not alive() then
        return finish()
      end
      if not passphrase then
        return finish(nil, "Decryption cancelled", vim.log.levels.WARN)
      end
      try_passphrase(passphrase, function()
        ctx.retry = true
        ask()
      end)
    end)
  end

  local function from_source()
    if source == "op" then
      screen.stage("Waiting for 1Password...")
      op_passphrase(function(passphrase, err)
        if not alive() then
          return finish()
        end
        if not passphrase then
          -- op errors look like "[ERROR] <date> <time> could not read secret '...': <reason>"
          local reason = err:gsub("^%[ERROR%]%s+%S+%s+%S+%s+", ""):match("([^:]+)$") or err
          notify("1Password: " .. vim.trim(reason) .. "\nAsking for the passphrase instead.", vim.log.levels.WARN)
          return ask()
        end
        try_passphrase(passphrase, function()
          notify("The passphrase from 1Password was rejected.\nAsking for it instead.", vim.log.levels.WARN)
          ask()
        end)
      end)
    elseif type(source) == "function" then
      local ok, passphrase = pcall(source, { file = file_path, key = ctx.key })
      if not ok or type(passphrase) ~= "string" or passphrase == "" then
        return finish(nil, "Passphrase provider returned nothing")
      end
      try_passphrase(passphrase, function()
        finish(nil, "Passphrase from the provider was rejected")
      end)
    else
      ask()
    end
  end

  local function with_passphrase()
    local key = ctx.key or "default"
    local cached = cache_get(key)
    if cached then
      return try_passphrase(cached, function()
        passphrase_cache[key] = nil
        from_source()
      end)
    end
    from_source()
  end

  --- Decrypt via gpg-agent only; on_need() runs if a passphrase is required.
  local function agent_attempt(on_need)
    spawn_decrypt(file_path, nil, function(result)
      if not alive() then
        return finish()
      end
      if result.code == 0 then
        return finish(result.stdout or "")
      end
      local status = parse_status(result.stderr)
      ctx.key = ctx.key or status.key
      if status.need_passphrase and source ~= "pinentry" then
        return on_need()
      end
      finish(nil, failure_message(result, status))
    end)
  end

  agent_attempt(function()
    screen.stage("Waiting for the passphrase...")
    acquire_lock(function(waited)
      if finished then
        return release_lock()
      end
      holding_lock = true
      if not alive() then
        return finish()
      end
      if waited then
        -- Another buffer may have just unlocked this key in gpg-agent.
        agent_attempt(with_passphrase)
      else
        with_passphrase()
      end
    end)
  end)
end

--- @param value string|string[]|nil
--- @return string[]
local function as_list(value)
  if type(value) == "string" then
    return { value }
  end
  return vim.deepcopy(value or {})
end

--- Guards shared by every encrypting write. Returns false to abort.
--- @param buf integer
--- @return boolean
local function write_allowed(buf)
  -- The buffer is empty until decryption finishes; writing it now would
  -- replace the real file with an encrypted empty one.
  if vim.b[buf].gpg_decrypting then
    notify("Not saved: still decrypting.\nThe file on disk is untouched.", vim.log.levels.ERROR)
    return false
  end

  -- Never overwrite a file whose decryption failed
  if vim.b[buf].gpg_decrypt_failed then
    notify("Not saved: decryption failed.\nThe file on disk is untouched.", vim.log.levels.ERROR)
    return false
  end

  -- Warn once if this content was edited before the buffer was protected
  -- (e.g. `:w secret.gpg` from a scratch buffer). The file will still be
  -- encrypted, but earlier plaintext may already have reached swap/ShaDa.
  if not vim.b[buf].gpg_protected_from_start and not vim.b[buf].gpg_leak_warned then
    vim.b[buf].gpg_leak_warned = true
    notify(
      "This buffer was not protected before this save:\n"
        .. "earlier plaintext may be in swap/ShaDa files.\n"
        .. "Open secrets with a .gpg name from the start.",
      vim.log.levels.WARN
    )
  end
  return true
end

--- Encrypt a buffer's content in memory and write it atomically to target.
--- @param buf integer
--- @param target string Destination path
--- @return boolean ok
--- @return string|nil content The plaintext that was encrypted
local function encrypt_buffer_to(buf, target)
  local lines = vim.api.nvim_buf_get_lines(buf, 0, -1, false)
  local content = table.concat(lines, "\n") .. "\n"

  -- Show progress around encryption. The key label is built only when
  -- progress is shown (it may shell out to gpg --list-secret-keys).
  local progress
  if M.config.show_progress ~= "none" then
    progress = start_progress("Encrypting with key " .. encryption_key_label())
  end
  local encrypted = M.encrypt(content)
  finish_progress(progress)

  if not encrypted or not atomic_write(target, encrypted) then
    return false
  end
  return true, content
end

--- @return table<string, boolean> set of long key ids of our secret (sub)keys
local function own_secret_key_ids()
  local ids = {}
  local result = run_gpg({ "--list-secret-keys", "--with-colons" })
  for line in (result.stdout or ""):gmatch("[^\n]+") do
    local fields = vim.split(line, ":", { plain = true })
    if (fields[1] == "sec" or fields[1] == "ssb") and fields[5] and fields[5] ~= "" then
      ids[fields[5]:upper()] = true
    end
  end
  return ids
end

--- Check that an encrypted file we just wrote is really recoverable before
--- deleting its plaintext. Decrypts it (without prompting) and compares the
--- content; if the passphrase is not cached, at least require that it is
--- encrypted to one of our own secret keys.
--- @param path string
--- @param expected string
--- @return boolean
local function verify_encrypted(path, expected)
  local result = run_gpg({ "--status-fd", "2", "--decrypt", "--", path })
  if result.code == 0 then
    return result.stdout == expected
  end
  local status = parse_status(result.stderr)
  if not status.need_passphrase then
    return false
  end
  local own = own_secret_key_ids()
  for _, keyid in ipairs(status.recipients) do
    if own[keyid:upper()] then
      return true
    end
  end
  return false
end

--- True when path is handled by the regular encrypted-file autocmds
--- (file_patterns), so the auto-encrypt handlers must leave it alone.
--- @param path string
--- @return boolean
local function is_encrypted_name(path)
  for _, pat in ipairs(as_list(M.config.file_patterns)) do
    local subject = pat:find("/", 1, true) and path or vim.fn.fnamemodify(path, ":t")
    if vim.fn.match(subject, vim.fn.glob2regpat(pat)) >= 0 then
      return true
    end
  end
  return false
end

--- `:w` on an auto-encrypted plaintext file (e.g. notes/alice.md): write
--- notes/alice.md.gpg instead, switch the buffer to it, and remove any
--- plaintext copy on disk. The plaintext file itself is never written.
--- @param buf integer
local function auto_encrypt_write(buf)
  local plain_path = vim.fn.expand("<afile>:p")
  if is_encrypted_name(plain_path) or not write_allowed(buf) then
    return
  end

  local target = plain_path .. ".gpg"
  local display = vim.fn.fnamemodify(target, ":t")

  -- Don't clobber an existing encrypted file with this buffer (e.g. a stale
  -- plaintext copy opened next to a newer .gpg) unless asked to with :w!.
  if uv.fs_stat(target) and vim.v.cmdbang ~= 1 then
    notify(display .. " already exists.\nOpen it instead, or :w! to overwrite it.", vim.log.levels.ERROR)
    return
  end

  local ok, content = encrypt_buffer_to(buf, target)
  if not ok then
    return -- buffer stays 'modified'; nothing was written
  end

  -- `:w other.md` writes an encrypted copy; the buffer keeps its name.
  -- (Compare with %:p, not nvim_buf_get_name(): the latter resolves symlinks.)
  if plain_path ~= vim.fn.expand("%:p") then
    notify("Wrote encrypted copy " .. display)
    return
  end

  -- From now on this is a regular .gpg buffer: later :w go to the .gpg
  -- file through the normal handler.
  local old_name = vim.api.nvim_buf_get_name(buf)
  vim.api.nvim_buf_set_name(buf, target)
  vim.bo[buf].modified = false
  vim.b[buf].gpg_decrypt_failed = false

  -- Renaming leaves an unlisted placeholder buffer with the old name; drop it
  -- so `:e #` can't bring back an empty plaintext file. (Exact name match:
  -- bufnr() treats names as patterns and would match the .gpg buffer.)
  for _, other in ipairs(vim.api.nvim_list_bufs()) do
    if
      other ~= buf
      and vim.api.nvim_buf_get_name(other) == old_name
      and not vim.bo[other].buflisted
      and not vim.api.nvim_buf_is_loaded(other)
    then
      pcall(vim.api.nvim_buf_delete, other, { force = true })
    end
  end

  local msg = "Saved as " .. display
  if uv.fs_stat(plain_path) and M.config.auto_encrypt.remove_plaintext then
    if verify_encrypted(target, content) then
      local removed, err = uv.fs_unlink(plain_path)
      if removed then
        msg = msg .. "\nPlaintext copy removed"
      else
        notify(
          "Could not remove plaintext " .. vim.fn.fnamemodify(plain_path, ":t") .. ":\n" .. tostring(err),
          vim.log.levels.ERROR
        )
      end
    else
      notify(
        "Kept plaintext "
          .. vim.fn.fnamemodify(plain_path, ":t")
          .. ":\ncould not verify that "
          .. display
          .. "\ndecrypts with your keys. Delete the plaintext\nonce you have checked the .gpg file.",
        vim.log.levels.WARN
      )
    end
  end
  notify(msg)
end

--- Set up autocmds for transparent GPG file handling
local function setup_autocmds()
  local group = vim.api.nvim_create_augroup("gpg_nvim", { clear = true })
  local pattern = as_list(M.config.file_patterns)
  local auto_patterns = vim.tbl_map(vim.fs.normalize, as_list(M.config.auto_encrypt.patterns))
  -- Every buffer that can hold plaintext secrets.
  local protected_patterns = vim.list_extend(vim.deepcopy(pattern), auto_patterns)

  -- Before reading OR creating: lock down the buffer/session against
  -- plaintext leaks. BufNewFile is essential: when you create a *new* .gpg
  -- file, BufReadPre never fires (there is nothing to read), so without this
  -- the swap file and ShaDa would leak the plaintext you type.
  -- (FileReadPre/Post are deliberately not handled: `:r file.gpg` would
  -- otherwise decrypt the host buffer's path and wipe the host buffer.)
  vim.api.nvim_create_autocmd({ "BufReadPre", "BufNewFile" }, {
    pattern = pattern,
    group = group,
    desc = "gpg.nvim: lock down buffer against plaintext leaks",
    callback = function(args)
      lockdown_buffer(true)

      -- Binary mode is only needed before an actual raw read that we then
      -- decrypt; a brand-new buffer has nothing to read.
      if args.event ~= "BufNewFile" then
        vim.opt_local.bin = true
      end
    end,
  })

  -- When an existing buffer is *renamed* to a .gpg name (e.g. :saveas or
  -- :file), apply protections from this point on. This cannot undo plaintext
  -- that already leaked while the buffer was edited under its old name, so we
  -- also warn the user.
  vim.api.nvim_create_autocmd("BufFilePost", {
    pattern = protected_patterns,
    group = group,
    desc = "gpg.nvim: protect buffer renamed to an encrypted name",
    callback = function()
      if not vim.b.gpg_protected_from_start then
        lockdown_buffer(false)
        vim.b.gpg_leak_warned = true
        notify(
          "This buffer was edited before it was encrypted:\n"
            .. "earlier text may be in swap/ShaDa files.\n"
            .. "Open secrets with a .gpg name from the start.",
          vim.log.levels.WARN
        )
      end
    end,
  })

  -- After reading: decrypt content
  vim.api.nvim_create_autocmd("BufReadPost", {
    pattern = pattern,
    group = group,
    desc = "gpg.nvim: decrypt file content",
    callback = function(args)
      local buf = args.buf
      local file_path = vim.api.nvim_buf_get_name(buf)

      -- New/empty file: nothing to decrypt, just leave it editable.
      if vim.fn.filereadable(file_path) ~= 1 or vim.fn.getfsize(file_path) <= 0 then
        vim.bo[buf].bin = false
        vim.b[buf].gpg_decrypt_failed = false
        return
      end

      -- Decrypt asynchronously so opening the file does not block the UI.
      -- Progress (fidget spinner or notification) is handled inside.
      decrypt_into_buffer_async(buf, file_path)
    end,
  })

  -- On write: encrypt content in memory and write atomically
  vim.api.nvim_create_autocmd("BufWriteCmd", {
    pattern = pattern,
    group = group,
    desc = "gpg.nvim: encrypt and write file",
    callback = function(args)
      if not write_allowed(args.buf) then
        return
      end

      -- Resolve the actual write target. For `:w` this is the buffer's own
      -- file; for `:w other.gpg` it is the other file (a copy).
      local target = vim.fn.expand("<afile>:p")
      if target == "" then
        target = vim.fn.expand("%:p")
      end

      -- On failure the buffer stays 'modified', so no data is lost.
      if encrypt_buffer_to(args.buf, target) then
        -- Clear 'modified' only when writing the buffer's own file (:w),
        -- not when writing a copy elsewhere (:w other.gpg).
        if target == vim.fn.expand("%:p") then
          vim.bo[args.buf].modified = false
        end
      end
    end,
  })

  if #auto_patterns > 0 then
    -- Plaintext files that are always saved encrypted: protect them from the
    -- start (no swap/undo/ShaDa), but they hold plaintext, so no binary read
    -- and no decrypt.
    vim.api.nvim_create_autocmd({ "BufReadPre", "BufNewFile" }, {
      pattern = auto_patterns,
      group = group,
      desc = "gpg.nvim: lock down auto-encrypted buffer against plaintext leaks",
      callback = function()
        lockdown_buffer(true)
      end,
    })

    vim.api.nvim_create_autocmd("BufWriteCmd", {
      pattern = auto_patterns,
      group = group,
      desc = "gpg.nvim: save as <file>.gpg instead of plaintext",
      callback = function(args)
        auto_encrypt_write(args.buf)
      end,
    })
  end

  -- Optionally keep decrypted content out of the system clipboard. The
  -- 'clipboard' option is global, so we disable it on entering an encrypted
  -- buffer and restore the user's value on leaving. Explicit clipboard
  -- registers ("+/"*) still work for deliberate copies.
  if not M.config.allow_clipboard then
    vim.api.nvim_create_autocmd("BufEnter", {
      pattern = protected_patterns,
      group = group,
      desc = "gpg.nvim: disable system clipboard in encrypted buffer",
      callback = function()
        if saved_clipboard == nil then
          saved_clipboard = vim.o.clipboard
        end
        vim.o.clipboard = ""
      end,
    })

    vim.api.nvim_create_autocmd("BufLeave", {
      pattern = protected_patterns,
      group = group,
      desc = "gpg.nvim: restore system clipboard on leaving encrypted buffer",
      callback = function()
        if saved_clipboard ~= nil then
          vim.o.clipboard = saved_clipboard
          saved_clipboard = nil
        end
      end,
    })

    -- If you normally yank straight to the system clipboard, a plain `y` in
    -- an encrypted buffer silently doesn't. Say so once, and how to copy.
    vim.api.nvim_create_autocmd("TextYankPost", {
      group = group,
      desc = "gpg.nvim: explain that yanks in encrypted buffers stay in Neovim",
      callback = function()
        local event = vim.v.event
        if
          clipboard_hint_shown
          or saved_clipboard == nil -- not inside a protected buffer
          or not saved_clipboard:find("unnamed", 1, true)
          or event.operator ~= "y"
          or event.regname ~= ""
        then
          return
        end
        clipboard_hint_shown = true
        notify(
          "Copied inside Neovim only: the system clipboard\n"
            .. 'is off in encrypted buffers. Use "+y to copy\n'
            .. "to it, or set allow_clipboard = true."
        )
      end,
    })
  end
end

--- Check the passphrase options, reporting problems once at setup.
local function validate_passphrase_config()
  local p = M.config.passphrase
  local valid = { prompt = true, op = true, pinentry = true }
  if type(p.source) ~= "function" and not valid[p.source] then
    notify("Unknown passphrase.source " .. vim.inspect(p.source) .. '.\nUsing "prompt".', vim.log.levels.ERROR)
    p.source = "prompt"
  end
  if p.source == "op" and (type(p.op_reference) ~= "string" or not p.op_reference:match("^op://")) then
    notify(
      'passphrase.source = "op" needs passphrase.op_reference,\n' .. 'e.g. "op://Private/GPG key/password"',
      vim.log.levels.ERROR
    )
  end
end

--- Initialize the plugin
--- @param opts GpgConfig|nil Configuration options
function M.setup(opts)
  if initialized then
    return
  end

  -- Requires vim.system() for binary-safe GPG I/O (Neovim 0.10+)
  if vim.fn.has("nvim-0.10") ~= 1 then
    notify("Requires Neovim 0.10 or later", vim.log.levels.ERROR)
    return
  end

  M.config = vim.tbl_deep_extend("force", M.config, opts or {})
  validate_passphrase_config()

  -- Verify GPG is available
  if vim.fn.executable(M.config.gpg_binary_path) ~= 1 then
    notify(M.config.gpg_binary_path .. " not found in PATH", vim.log.levels.WARN)
    return
  end

  -- Teach Neovim the .gpg extension maps to the "gpg" filetype. (The
  -- decrypted buffer is re-typed to the inner filetype, e.g. markdown, when
  -- possible; "gpg" is the fallback for names like secret.gpg.)
  vim.filetype.add({ extension = { gpg = "gpg" } })

  -- Register a lock icon for .gpg files (best-effort; needs nvim-web-devicons).
  -- The glyph is built from its codepoint (nf-fa-lock, U+F023) so the source
  -- file stays plain ASCII.
  local ok_icons, devicons = pcall(require, "nvim-web-devicons")
  if ok_icons then
    devicons.set_icon({
      gpg = { icon = vim.fn.nr2char(0xf023), color = "#e0af68", name = "Gpg" },
    })
  end

  vim.api.nvim_create_user_command("GpgClearCache", function(cmd)
    M.clear_passphrase_cache()
    if cmd.bang then
      local ok, result = pcall(function()
        return vim.system({ "gpgconf", "--reload", "gpg-agent" }):wait()
      end)
      if not ok or result.code ~= 0 then
        notify("Could not flush gpg-agent\n(gpgconf --reload gpg-agent failed)", vim.log.levels.ERROR)
        return
      end
      notify("Forgot cached passphrases\n(Neovim and gpg-agent)")
    else
      notify("Forgot passphrases cached by Neovim.\nUse :GpgClearCache! to also flush gpg-agent.")
    end
  end, { bang = true, desc = "gpg.nvim: forget cached passphrases" })

  setup_autocmds()
  initialized = true
end

return M

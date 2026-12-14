-- Tests for gpg.nvim
-- Run with: nvim --headless -c "PlenaryBustedDirectory tests/ {minimal_init = 'tests/minimal_init.lua'}"
--
-- These tests are hermetic: instead of invoking the real `gpg` binary (which
-- depends on the user's keyring and may even hit the network), tests that
-- exercise encrypt/decrypt point `gpg_binary_path` at a small shell stub whose
-- behaviour we control.

--- Create an executable stub script that mimics a gpg invocation.
--- @param body string Shell script body (after the shebang)
--- @return string path Path to the executable stub
local function make_stub(body)
  local path = vim.fn.tempname()
  -- One list item per line: writefile() turns embedded newlines into NULs.
  vim.fn.writefile(vim.list_extend({ "#!/bin/sh" }, vim.split(body, "\n", { plain = true })), path)
  vim.fn.setfperm(path, "rwxr-xr-x")
  return path
end

describe("gpg.nvim", function()
  local gpg

  before_each(function()
    -- Fresh require to reset state (initialized flag, config)
    package.loaded["gpg"] = nil
    gpg = require("gpg")
  end)

  describe("config", function()
    it("has sensible defaults", function()
      assert.equals("gpg", gpg.config.gpg_binary_path)
      assert.equals("*.gpg", gpg.config.file_patterns)
      assert.is_nil(gpg.config.default_recipient)
      assert.is_false(gpg.config.use_armor)
      assert.is_false(gpg.config.allow_clipboard)
      assert.equals("spinner", gpg.config.show_progress)
    end)
  end)

  describe("setup", function()
    it("merges user options with defaults", function()
      gpg.setup({ default_recipient = "test@example.com", use_armor = true })
      assert.equals("gpg", gpg.config.gpg_binary_path)
      assert.equals("test@example.com", gpg.config.default_recipient)
      assert.is_true(gpg.config.use_armor)
    end)

    it("accepts a custom gpg binary path", function()
      gpg.setup({ gpg_binary_path = "/opt/bin/gpg2" })
      assert.equals("/opt/bin/gpg2", gpg.config.gpg_binary_path)
    end)

    it("accepts an array of patterns", function()
      gpg.setup({ file_patterns = { "*.gpg", "*.asc" } })
      assert.same({ "*.gpg", "*.asc" }, gpg.config.file_patterns)
    end)

    it("creates the autocmd group", function()
      gpg.setup()
      local autocmds = vim.api.nvim_get_autocmds({ group = "gpg_nvim" })
      assert.is_true(#autocmds > 0)
    end)
  end)

  describe("decrypt", function()
    it("returns empty string for a nonexistent file", function()
      gpg.setup()
      assert.equals("", gpg.decrypt("/nonexistent/file.gpg"))
    end)

    it("returns empty string for an empty file", function()
      gpg.setup()
      local tmp = vim.fn.tempname() .. ".gpg"
      vim.fn.writefile({}, tmp)
      assert.equals("", gpg.decrypt(tmp))
      vim.fn.delete(tmp)
    end)

    it("returns decrypted output on success", function()
      -- Stub prints fixed plaintext and exits 0
      local stub = make_stub("echo decrypted-content")
      gpg.config.gpg_binary_path = stub

      local tmp = vim.fn.tempname() .. ".gpg"
      vim.fn.writefile({ "ciphertext" }, tmp) -- non-empty so decrypt runs
      local result = gpg.decrypt(tmp)
      assert.equals("decrypted-content\n", result)

      vim.fn.delete(tmp)
      vim.fn.delete(stub)
    end)

    it("returns nil when gpg exits non-zero", function()
      local stub = make_stub("echo error >&2; exit 2")
      gpg.config.gpg_binary_path = stub

      local tmp = vim.fn.tempname() .. ".gpg"
      vim.fn.writefile({ "ciphertext" }, tmp)
      assert.is_nil(gpg.decrypt(tmp))

      vim.fn.delete(tmp)
      vim.fn.delete(stub)
    end)
  end)

  describe("encrypt", function()
    it("returns encrypted output on success", function()
      -- Stub wraps stdin so we can confirm content is piped through
      local stub = make_stub("printf 'ENC:'; cat")
      gpg.config.gpg_binary_path = stub

      local result = gpg.encrypt("secret")
      assert.equals("ENC:secret", result)
      vim.fn.delete(stub)
    end)

    it("returns nil when gpg exits non-zero", function()
      local stub = make_stub("echo failed >&2; exit 2")
      gpg.config.gpg_binary_path = stub

      assert.is_nil(gpg.encrypt("secret"))
      vim.fn.delete(stub)
    end)
  end)

  describe("leak prevention", function()
    it("locks down a brand-new encrypted file (swap/undo/shada)", function()
      gpg.setup()

      -- A path that does not exist yet -> BufNewFile, not BufReadPre
      local tmp = vim.fn.tempname() .. ".gpg"
      pcall(vim.cmd, "edit " .. vim.fn.fnameescape(tmp))

      assert.is_false(vim.bo.swapfile) -- no plaintext swap file
      assert.is_false(vim.bo.undofile) -- no persistent undo
      assert.is_false(vim.bo.modeline) -- no modeline execution
      assert.equals("", vim.o.shada) -- no register/history persistence
      assert.is_true(vim.b.gpg_protected_from_start)

      vim.cmd("silent! bwipeout!")
      vim.fn.delete(tmp)
    end)

    it("marks a buffer renamed into a .gpg name as not protected from start", function()
      gpg.setup()

      vim.cmd("enew")
      vim.api.nvim_buf_set_lines(0, 0, -1, false, { "edited before encryption" })
      local tmp = vim.fn.tempname() .. ".gpg"
      pcall(vim.cmd, "saveas " .. vim.fn.fnameescape(tmp)) -- BufFilePost fires

      -- Protections now applied, but flagged as a late/unsafe transition
      assert.is_nil(vim.b.gpg_protected_from_start)
      assert.is_false(vim.bo.swapfile)
      assert.equals("", vim.o.shada)

      vim.cmd("silent! bwipeout!")
      vim.fn.delete(tmp)
    end)
  end)

  describe("clipboard protection", function()
    after_each(function()
      vim.o.clipboard = ""
      vim.cmd("silent! %bwipeout!")
    end)

    it("disables the system clipboard inside an encrypted buffer by default", function()
      vim.o.clipboard = "unnamedplus"
      gpg.setup()

      local tmp = vim.fn.tempname() .. ".gpg"
      pcall(vim.cmd, "edit " .. vim.fn.fnameescape(tmp)) -- BufEnter fires
      assert.equals("", vim.o.clipboard)

      -- Leaving the encrypted buffer restores the user's setting
      vim.cmd("enew") -- BufLeave fires on the gpg buffer
      assert.equals("unnamedplus", vim.o.clipboard)

      vim.fn.delete(tmp)
    end)

    it("explains once that a plain yank stayed inside Neovim", function()
      vim.o.clipboard = "unnamedplus"
      gpg.setup()
      local messages = {}
      local real_notify = vim.notify
      vim.notify = function(msg)
        table.insert(messages, msg)
      end

      local tmp = vim.fn.tempname() .. ".gpg"
      pcall(vim.cmd, "edit " .. vim.fn.fnameescape(tmp))
      vim.api.nvim_buf_set_lines(0, 0, -1, false, { "secret" })
      vim.cmd("normal! yy")
      vim.cmd("normal! yy")
      vim.cmd('normal! "ayy') -- explicit register: no hint
      vim.notify = real_notify

      assert.equals(1, #messages)
      assert.truthy(messages[1]:find('"+y', 1, true))
      vim.fn.delete(tmp)
    end)

    it("leaves the clipboard untouched when allow_clipboard = true", function()
      vim.o.clipboard = "unnamedplus"
      gpg.setup({ allow_clipboard = true })

      local tmp = vim.fn.tempname() .. ".gpg"
      pcall(vim.cmd, "edit " .. vim.fn.fnameescape(tmp))
      assert.equals("unnamedplus", vim.o.clipboard)

      vim.fn.delete(tmp)
    end)
  end)

  describe("write guard on failed decryption", function()
    -- Note: driving decryption through `:edit` inside a plenary busted
    -- coroutine is unreliable (vim.system():wait() in an autocmd does not
    -- complete in that context), so we set the documented post-failure state
    -- directly and assert the actual safety property: the write autocmd must
    -- refuse to overwrite the original file. The decrypt-returns-nil case is
    -- covered separately by the "decrypt" tests.
    it("refuses to overwrite the original file when decryption failed", function()
      gpg.setup()

      -- A non-empty encrypted file with known sentinel content on disk
      local tmp = vim.fn.tempname() .. ".gpg"
      vim.fn.writefile({ "ORIGINAL-CIPHERTEXT" }, tmp)

      -- Open WITHOUT autocmds (no decrypt), then simulate the state the
      -- BufReadPost handler sets when decryption fails.
      vim.cmd("noautocmd edit " .. vim.fn.fnameescape(tmp))
      vim.b.gpg_decrypt_failed = true

      -- A normal write must trigger the guard and leave the file untouched
      pcall(vim.cmd, "silent! write")

      local on_disk = vim.fn.readfile(tmp)
      assert.same({ "ORIGINAL-CIPHERTEXT" }, on_disk)

      vim.cmd("silent! bwipeout!")
      vim.fn.delete(tmp)
    end)
  end)
  describe("passphrase handling", function()
    -- A fake gpg that imitates real GnuPG status output (captured from
    -- GnuPG 2.5): with --pinentry-mode error it reports "No pinentry" unless
    -- the fake agent cache file exists; with loopback it reads the passphrase
    -- from stdin and accepts only "right". Every invocation's argv is logged.
    local dir, gpg_log, op_log, agent_file, secret_file
    local real_inputsecret

    local function fake_gpg(opts)
      opts = opts or {}
      return make_stub(table.concat({
        'echo "$*" >> ' .. vim.fn.shellescape(gpg_log),
        'case "$*" in',
        '  *"--pinentry-mode error"*)',
        "    if [ -f " .. vim.fn.shellescape(agent_file) .. " ]; then printf 'line one\\nline two\\n'; exit 0; fi",
        "    echo '[GNUPG:] KEY_CONSIDERED ABCDEF0123456789ABCDEF0123456789ABCDEF01 0' >&2",
        "    echo 'gpg: decryption failed: No pinentry' >&2",
        "    echo '[GNUPG:] ERROR pkdecrypt_failed 67108949' >&2",
        "    exit 2;;",
        '  *"--pinentry-mode loopback"*)',
        "    read -r pass",
        '    if [ "$pass" = "right" ]; then',
        opts.agent_caches and ("      touch " .. vim.fn.shellescape(agent_file)) or "      :",
        "      printf 'line one\\nline two\\n'; exit 0",
        "    fi",
        "    echo 'gpg: decryption failed: Bad passphrase' >&2",
        "    echo '[GNUPG:] ERROR pkdecrypt_failed 67108875' >&2",
        "    exit 2;;",
        "esac",
        "printf 'line one\\nline two\\n'",
      }, "\n"))
    end

    local function fake_op(body)
      return make_stub('echo "$*" >> ' .. vim.fn.shellescape(op_log) .. "\n" .. body)
    end

    local function read_log(path)
      return vim.fn.filereadable(path) == 1 and vim.fn.readfile(path) or {}
    end

    --- Edit the encrypted file and wait for the async decrypt to settle.
    local function open_and_wait()
      vim.cmd("edit " .. vim.fn.fnameescape(secret_file))
      local buf = vim.api.nvim_get_current_buf()
      local settled = vim.wait(5000, function()
        return vim.b[buf].gpg_decrypting == false
      end, 10)
      assert.is_true(settled, "decryption did not finish")
      return buf
    end

    local function setup_with(passphrase_opts, gpg_opts)
      gpg.setup({
        gpg_binary_path = fake_gpg(gpg_opts),
        show_progress = "none",
        passphrase = passphrase_opts,
      })
    end

    before_each(function()
      dir = vim.fn.tempname()
      vim.fn.mkdir(dir, "p")
      gpg_log = dir .. "/gpg.log"
      op_log = dir .. "/op.log"
      agent_file = dir .. "/agent-cached"
      secret_file = dir .. "/secret.txt.gpg"
      vim.fn.writefile({ "CIPHERTEXT" }, secret_file)
      real_inputsecret = vim.fn.inputsecret
    end)

    after_each(function()
      vim.fn.inputsecret = real_inputsecret
      vim.cmd("silent! %bwipeout!")
      vim.fn.delete(dir, "rf")
    end)

    it("opens silently when gpg-agent already has the passphrase", function()
      vim.fn.writefile({}, agent_file)
      setup_with({ source = "op", op_reference = "op://Private/GPG/password", op_binary = fake_op("echo right") })

      local buf = open_and_wait()

      assert.same({ "line one", "line two" }, vim.api.nvim_buf_get_lines(buf, 0, -1, false))
      assert.is_true(vim.bo[buf].modifiable)
      assert.same({}, read_log(op_log)) -- 1Password never consulted
      local calls = read_log(gpg_log)
      assert.equals(1, #calls)
      assert.truthy(calls[1]:find("--pinentry-mode error", 1, true))
    end)

    it("reads the passphrase from 1Password and pipes it to gpg via stdin", function()
      setup_with({ source = "op", op_reference = "op://Private/GPG/password", op_binary = fake_op("echo right") })

      local buf = open_and_wait()

      assert.same({ "line one", "line two" }, vim.api.nvim_buf_get_lines(buf, 0, -1, false))
      assert.is_false(vim.b[buf].gpg_decrypt_failed)
      assert.same({ "read op://Private/GPG/password" }, read_log(op_log))

      local calls = read_log(gpg_log)
      assert.equals(2, #calls)
      assert.truthy(calls[2]:find("--pinentry-mode loopback --passphrase-fd 0", 1, true))
      for _, argv in ipairs(calls) do
        assert.is_nil(argv:find("right", 1, true)) -- never on the command line
      end
    end)

    it("passes --account to 1Password when configured", function()
      setup_with({
        source = "op",
        op_reference = "op://Private/GPG/password",
        op_account = "my.1password.com",
        op_binary = fake_op("echo right"),
      })

      open_and_wait()

      assert.same({ "read --account my.1password.com op://Private/GPG/password" }, read_log(op_log))
    end)

    it("falls back to the in-Neovim prompt when 1Password fails", function()
      local prompts = 0
      vim.fn.inputsecret = function()
        prompts = prompts + 1
        return "right"
      end
      setup_with({
        source = "op",
        op_reference = "op://Private/GPG/password",
        op_binary = fake_op("echo 'not signed in' >&2; exit 1"),
      })

      local buf = open_and_wait()

      assert.equals(1, prompts)
      assert.same({ "line one", "line two" }, vim.api.nvim_buf_get_lines(buf, 0, -1, false))
    end)

    it("prompts inside Neovim and asks again after a wrong passphrase", function()
      local answers = { "wrong", "right" }
      local prompts = {}
      vim.fn.inputsecret = function(msg)
        table.insert(prompts, msg)
        return table.remove(answers, 1)
      end
      setup_with({ source = "prompt" })

      local buf = open_and_wait()

      assert.equals(2, #prompts)
      assert.truthy(prompts[1]:find("secret.txt.gpg", 1, true))
      assert.truthy(prompts[2]:find("Bad passphrase", 1, true))
      assert.same({ "line one", "line two" }, vim.api.nvim_buf_get_lines(buf, 0, -1, false))
    end)

    it("locks the buffer and protects the file when the prompt is cancelled", function()
      vim.fn.inputsecret = function()
        return ""
      end
      setup_with({ source = "prompt" })

      local buf = open_and_wait()

      assert.is_true(vim.b[buf].gpg_decrypt_failed)
      assert.is_false(vim.bo[buf].modifiable)
      assert.is_true(vim.bo[buf].readonly)
      assert.is_false(vim.bo[buf].bin)
      pcall(vim.cmd, "silent! write!")
      assert.same({ "CIPHERTEXT" }, vim.fn.readfile(secret_file))
    end)

    it("gives up after three wrong passphrases", function()
      local prompts = 0
      vim.fn.inputsecret = function()
        prompts = prompts + 1
        return "wrong"
      end
      setup_with({ source = "prompt" })

      local buf = open_and_wait()

      assert.equals(3, prompts)
      assert.is_true(vim.b[buf].gpg_decrypt_failed)
    end)

    it("uses a custom passphrase function", function()
      local seen
      setup_with({
        source = function(ctx)
          seen = ctx
          return "right"
        end,
      })

      local buf = open_and_wait()

      assert.same({ "line one", "line two" }, vim.api.nvim_buf_get_lines(buf, 0, -1, false))
      assert.equals(vim.api.nvim_buf_get_name(buf), seen.file)
      assert.equals("ABCDEF0123456789ABCDEF0123456789ABCDEF01", seen.key)
    end)

    it("remembers the passphrase in Neovim memory when cache_ttl is set", function()
      setup_with({
        source = "op",
        op_reference = "op://Private/GPG/password",
        op_binary = fake_op("echo right"),
        cache_ttl = -1,
      })

      open_and_wait()
      vim.cmd("silent! %bwipeout!")
      local buf = open_and_wait()

      assert.same({ "line one", "line two" }, vim.api.nvim_buf_get_lines(buf, 0, -1, false))
      assert.equals(1, #read_log(op_log)) -- second open used the cache

      gpg.clear_passphrase_cache()
      vim.cmd("silent! %bwipeout!")
      open_and_wait()
      assert.equals(2, #read_log(op_log))
    end)

    it("does not keep the passphrase in Neovim memory by default", function()
      setup_with({ source = "op", op_reference = "op://Private/GPG/password", op_binary = fake_op("echo right") })

      open_and_wait()
      vim.cmd("silent! %bwipeout!")
      open_and_wait()

      assert.equals(2, #read_log(op_log))
    end)

    it("asks once when several encrypted buffers need the passphrase", function()
      local prompts = 0
      vim.fn.inputsecret = function()
        prompts = prompts + 1
        return "right"
      end
      local second = dir .. "/other.txt.gpg"
      vim.fn.writefile({ "CIPHERTEXT" }, second)
      -- The fake agent caches after the first loopback success, like gpg-agent.
      setup_with({ source = "prompt" }, { agent_caches = true })

      vim.cmd("edit " .. vim.fn.fnameescape(secret_file))
      local buf1 = vim.api.nvim_get_current_buf()
      vim.cmd("edit " .. vim.fn.fnameescape(second))
      local buf2 = vim.api.nvim_get_current_buf()
      assert.is_true(vim.wait(5000, function()
        return vim.b[buf1].gpg_decrypting == false and vim.b[buf2].gpg_decrypting == false
      end, 10))

      assert.equals(1, prompts)
      assert.same({ "line one", "line two" }, vim.api.nvim_buf_get_lines(buf1, 0, -1, false))
      assert.same({ "line one", "line two" }, vim.api.nvim_buf_get_lines(buf2, 0, -1, false))
    end)

    it("leaves gpg-agent's pinentry alone when source = 'pinentry'", function()
      setup_with({ source = "pinentry" })

      open_and_wait()

      for _, argv in ipairs(read_log(gpg_log)) do
        assert.is_nil(argv:find("--pinentry-mode", 1, true))
      end
    end)

    it("refuses to write while decryption is still running", function()
      gpg.setup({
        gpg_binary_path = make_stub("sleep 1; printf 'line one\\n'"),
        show_progress = "none",
      })

      vim.cmd("edit " .. vim.fn.fnameescape(secret_file))
      local buf = vim.api.nvim_get_current_buf()
      assert.is_true(vim.b[buf].gpg_decrypting)
      pcall(vim.cmd, "silent! write!")
      assert.same({ "CIPHERTEXT" }, vim.fn.readfile(secret_file))

      assert.is_true(vim.wait(5000, function()
        return vim.b[buf].gpg_decrypting == false
      end, 10))
      assert.same({ "line one" }, vim.api.nvim_buf_get_lines(buf, 0, -1, false))
    end)

    it("does not hook :read, which would decrypt into the wrong buffer", function()
      gpg.setup()
      assert.same({}, vim.api.nvim_get_autocmds({ group = "gpg_nvim", event = "FileReadPost" }))
      assert.same({}, vim.api.nvim_get_autocmds({ group = "gpg_nvim", event = "FileReadPre" }))
    end)

    it("re-applies leak protections after the inner filetype is set", function()
      vim.fn.writefile({}, agent_file)
      setup_with({ source = "prompt" })
      local group = vim.api.nvim_create_augroup("gpg_test_ft", { clear = true })
      vim.api.nvim_create_autocmd("FileType", {
        group = group,
        pattern = "text",
        command = "setlocal swapfile undofile",
      })

      local buf = open_and_wait()

      assert.equals("text", vim.bo[buf].filetype)
      assert.is_false(vim.bo[buf].swapfile)
      assert.is_false(vim.bo[buf].undofile)
      vim.api.nvim_del_augroup_by_id(group)
    end)

    it("never lets the synchronous decrypt/encrypt API launch pinentry", function()
      setup_with({ source = "prompt" })
      vim.fn.writefile({}, agent_file)

      gpg.decrypt(secret_file)
      gpg.encrypt("secret")

      local calls = read_log(gpg_log)
      assert.equals(2, #calls)
      for _, argv in ipairs(calls) do
        assert.truthy(argv:find("--pinentry-mode error", 1, true))
      end
    end)
  end)
  describe("auto_encrypt", function()
    -- Fake gpg: encrypt = "ENC:" .. stdin; decrypt strips the "ENC:" prefix
    -- from the file (the last argument), so verification round-trips.
    local ENCRYPT_DECRYPT = table.concat({
      'case "$*" in',
      "  *--decrypt*) for a; do f=$a; done; tail -c +5 \"$f\";;",
      "  *--list-secret-keys*) ;;",
      "  *) printf 'ENC:'; cat;;",
      "esac",
    }, "\n")

    local dir, notes

    local function setup_auto(gpg_body, extra)
      gpg.setup(vim.tbl_deep_extend("force", {
        gpg_binary_path = make_stub(gpg_body or ENCRYPT_DECRYPT),
        show_progress = "none",
        auto_encrypt = { patterns = { "*/autoenc-notes/*.md" } },
      }, extra or {}))
    end

    local function edit(path)
      vim.cmd("edit " .. vim.fn.fnameescape(path))
      return vim.api.nvim_get_current_buf()
    end

    local function exists(path)
      return vim.uv.fs_stat(path) ~= nil
    end

    before_each(function()
      dir = vim.fn.tempname()
      notes = dir .. "/autoenc-notes"
      vim.fn.mkdir(notes, "p")
    end)

    after_each(function()
      vim.cmd("silent! %bwipeout!")
      vim.fn.delete(dir, "rf")
    end)

    it("protects a new note from the start and saves it only as .gpg", function()
      setup_auto()
      local buf = edit(notes .. "/alice.md")

      assert.is_false(vim.bo[buf].swapfile)
      assert.is_false(vim.bo[buf].undofile)
      assert.is_true(vim.b[buf].gpg_protected_from_start)

      vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "# Alice", "notes" })
      vim.cmd("silent write")

      assert.is_false(exists(notes .. "/alice.md")) -- plaintext never written
      assert.equals("ENC:# Alice\nnotes\n", table.concat(vim.fn.readfile(notes .. "/alice.md.gpg", "b"), "\n"))
      assert.equals("rw-------", vim.fn.getfperm(notes .. "/alice.md.gpg"))
      assert.truthy(vim.api.nvim_buf_get_name(buf):match("/alice%.md%.gpg$"))
      assert.is_false(vim.bo[buf].modified)
      for _, b in ipairs(vim.api.nvim_list_bufs()) do -- no placeholder buffer left
        assert.is_nil(vim.api.nvim_buf_get_name(b):match("/alice%.md$"))
      end
    end)

    it("keeps saving to the .gpg file after the first write", function()
      setup_auto()
      local buf = edit(notes .. "/alice.md")
      vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "v1" })
      vim.cmd("silent write")
      vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "v2" })
      vim.cmd("silent write")

      assert.same({ "ENC:v2" }, vim.fn.readfile(notes .. "/alice.md.gpg"))
      assert.is_false(exists(notes .. "/alice.md"))
    end)

    it("removes an existing plaintext file once the encrypted copy is verified", function()
      vim.fn.writefile({ "from template" }, notes .. "/bob.md")
      setup_auto()
      local buf = edit(notes .. "/bob.md")
      assert.same({ "from template" }, vim.api.nvim_buf_get_lines(buf, 0, -1, false))

      vim.cmd("silent write")

      assert.is_false(exists(notes .. "/bob.md"))
      assert.same({ "ENC:from template" }, vim.fn.readfile(notes .. "/bob.md.gpg"))
    end)

    it("keeps the plaintext when the encrypted copy does not decrypt to the same text", function()
      vim.fn.writefile({ "original" }, notes .. "/bob.md")
      setup_auto(table.concat({
        'case "$*" in',
        "  *--decrypt*) echo something-else;;",
        "  *) printf 'ENC:'; cat;;",
        "esac",
      }, "\n"))
      edit(notes .. "/bob.md")

      vim.cmd("silent write")

      assert.same({ "original" }, vim.fn.readfile(notes .. "/bob.md"))
      assert.is_true(exists(notes .. "/bob.md.gpg"))
    end)

    it("without a cached passphrase, removes plaintext only if encrypted to one of our keys", function()
      local function stub_for(owned_keyid)
        return table.concat({
          'case "$*" in',
          "  *--decrypt*)",
          "    echo '[GNUPG:] ENC_TO CF8305747F25268D 18 0' >&2",
          "    echo '[GNUPG:] ERROR pkdecrypt_failed 67108949' >&2",
          "    exit 2;;",
          "  *--list-secret-keys*) echo 'ssb:u:255:18:" .. owned_keyid .. ":1:::::::::';;",
          "  *) printf 'ENC:'; cat;;",
          "esac",
        }, "\n")
      end

      vim.fn.writefile({ "mine" }, notes .. "/own.md")
      setup_auto(stub_for("CF8305747F25268D"))
      edit(notes .. "/own.md")
      vim.cmd("silent write")
      assert.is_false(exists(notes .. "/own.md"))

      package.loaded["gpg"] = nil
      gpg = require("gpg")
      vim.fn.writefile({ "theirs" }, notes .. "/other.md")
      setup_auto(stub_for("0000000000000000"))
      edit(notes .. "/other.md")
      vim.cmd("silent write")
      assert.same({ "theirs" }, vim.fn.readfile(notes .. "/other.md"))
    end)

    it("keeps the plaintext when remove_plaintext = false", function()
      vim.fn.writefile({ "keep me" }, notes .. "/bob.md")
      setup_auto(nil, { auto_encrypt = { remove_plaintext = false } })
      edit(notes .. "/bob.md")
      vim.cmd("silent write")

      assert.same({ "keep me" }, vim.fn.readfile(notes .. "/bob.md"))
      assert.is_true(exists(notes .. "/bob.md.gpg"))
    end)

    it("refuses to overwrite an existing .gpg file unless :w! is used", function()
      vim.fn.writefile({ "NEWER-CIPHERTEXT" }, notes .. "/carol.md.gpg")
      setup_auto()
      local buf = edit(notes .. "/carol.md")
      vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "stale" })

      pcall(vim.cmd, "silent write")
      assert.same({ "NEWER-CIPHERTEXT" }, vim.fn.readfile(notes .. "/carol.md.gpg"))
      assert.is_true(vim.bo[buf].modified)
      assert.is_false(exists(notes .. "/carol.md"))

      vim.cmd("silent write!")
      assert.same({ "ENC:stale" }, vim.fn.readfile(notes .. "/carol.md.gpg"))
    end)

    it("leaves markdown outside the configured patterns alone", function()
      setup_auto()
      vim.fn.mkdir(dir .. "/code", "p")
      local buf = edit(dir .. "/code/README.md")
      vim.api.nvim_buf_set_lines(buf, 0, -1, false, { "public" })
      vim.cmd("silent write")

      assert.same({ "public" }, vim.fn.readfile(dir .. "/code/README.md"))
      assert.is_false(exists(dir .. "/code/README.md.gpg"))
    end)

    it("expands ~ in patterns", function()
      gpg.setup({ auto_encrypt = { patterns = { "~/autoenc-test/*.md" } } })
      local autocmds = vim.api.nvim_get_autocmds({ group = "gpg_nvim", event = "BufWriteCmd" })
      local found = false
      for _, au in ipairs(autocmds) do
        if au.pattern == vim.fs.normalize("~") .. "/autoenc-test/*.md" then
          found = true
        end
      end
      assert.is_true(found)
    end)
  end)

  describe("loading screen", function()
    local ns = vim.api.nvim_create_namespace("gpg_nvim_loading")
    local dir, secret_file

    --- All virtual-line text currently drawn in buf by the loading screen.
    local function screen_text(buf)
      local texts = {}
      for _, mark in ipairs(vim.api.nvim_buf_get_extmarks(buf, ns, 0, -1, { details = true })) do
        for _, vline in ipairs(mark[4].virt_lines or {}) do
          for _, chunk in ipairs(vline) do
            table.insert(texts, chunk[1])
          end
        end
      end
      return table.concat(texts, " ")
    end

    before_each(function()
      dir = vim.fn.tempname()
      vim.fn.mkdir(dir, "p")
      secret_file = dir .. "/secret.txt.gpg"
      vim.fn.writefile({ "CIPHERTEXT" }, secret_file)
    end)

    after_each(function()
      vim.fn.inputsecret = nil -- restore the builtin
      vim.cmd("silent! %bwipeout!")
      vim.fn.delete(dir, "rf")
    end)

    it("shows a centered message while decrypting and removes it afterwards", function()
      gpg.setup({ gpg_binary_path = make_stub("sleep 1; printf 'plain\\n'"), show_progress = "none" })

      vim.cmd("edit " .. vim.fn.fnameescape(secret_file))
      local buf = vim.api.nvim_get_current_buf()
      assert.is_true(vim.wait(900, function()
        return screen_text(buf):find("Decrypting...", 1, true) ~= nil
      end, 20))
      assert.truthy(screen_text(buf):find("secret.txt.gpg", 1, true))
      assert.same({ "" }, vim.api.nvim_buf_get_lines(buf, 0, -1, false)) -- not buffer content

      assert.is_true(vim.wait(5000, function()
        return vim.b[buf].gpg_decrypting == false
      end, 20))
      assert.equals("", screen_text(buf))
      assert.same({ "plain" }, vim.api.nvim_buf_get_lines(buf, 0, -1, false))
    end)

    it("explains a failed decryption in the buffer", function()
      vim.fn.inputsecret = function()
        return ""
      end
      gpg.setup({
        gpg_binary_path = make_stub(table.concat({
          "echo '[GNUPG:] ERROR pkdecrypt_failed 67108949' >&2",
          "exit 2",
        }, "\n")),
        show_progress = "none",
      })

      vim.cmd("edit " .. vim.fn.fnameescape(secret_file))
      local buf = vim.api.nvim_get_current_buf()
      assert.is_true(vim.wait(5000, function()
        return vim.b[buf].gpg_decrypting == false
      end, 20))

      local text = screen_text(buf)
      assert.truthy(text:find("Could not decrypt secret.txt.gpg", 1, true))
      assert.truthy(text:find("Decryption cancelled", 1, true))
      assert.truthy(text:find("Run :e to try again", 1, true))
    end)

    it("can be turned off", function()
      gpg.setup({
        gpg_binary_path = make_stub("sleep 1; printf 'plain\\n'"),
        show_progress = "none",
        show_loading_screen = false,
      })

      vim.cmd("edit " .. vim.fn.fnameescape(secret_file))
      local buf = vim.api.nvim_get_current_buf()
      vim.wait(400)
      assert.equals("", screen_text(buf))
      vim.wait(5000, function()
        return vim.b[buf].gpg_decrypting == false
      end, 20)
    end)
  end)
end)

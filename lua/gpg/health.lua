-- Health check for gpg.nvim
-- Run with :checkhealth gpg

local M = {}

--- Run a command and return stdout, or nil if it fails / is missing.
--- @param cmd string[]
--- @return string|nil
local function capture(cmd)
  local ok, result = pcall(function()
    return vim.system(cmd, { text = true }):wait()
  end)
  if not ok or result.code ~= 0 then
    return nil
  end
  return result.stdout or ""
end

--- Read the effective value of a gpg-agent option via gpgconf.
--- @param name string
--- @return string|nil value (nil = unset / unknown)
local function agent_option(name)
  local out = capture({ "gpgconf", "--list-options", "gpg-agent" })
  if not out then
    return nil
  end
  for line in out:gmatch("[^\n]+") do
    local fields = vim.split(line, ":", { plain = true })
    if fields[1] == name then
      local value = fields[10]
      if value == nil or value == "" then
        value = fields[8] -- default value
      end
      return value ~= "" and value or nil
    end
  end
  return nil
end

local function check_passphrase(gpg)
  local p = gpg.config.passphrase
  local source = type(p.source) == "function" and "custom function" or p.source
  vim.health.info("Passphrase source: " .. source)

  if p.source == "op" then
    if vim.fn.executable(p.op_binary or "op") == 1 then
      vim.health.ok("1Password CLI found: " .. vim.fn.exepath(p.op_binary or "op"))
    else
      vim.health.error("1Password CLI not found: " .. (p.op_binary or "op"), {
        "Install it (brew install 1password-cli) or set passphrase.op_binary",
      })
    end
    if type(p.op_reference) == "string" and p.op_reference:match("^op://") then
      vim.health.ok("1Password reference: " .. p.op_reference)
    else
      vim.health.error("passphrase.op_reference is not set", {
        'e.g. op_reference = "op://Private/GPG key/password"',
      })
    end
    vim.health.info(
      "Enable 1Password app integration (Settings > Developer > Integrate with 1Password CLI) "
        .. "so `op` unlocks with Touch ID; a terminal sign-in cannot work inside Neovim."
    )
  end

  if p.source == "pinentry" then
    local program = agent_option("pinentry-program") or "pinentry"
    local name = vim.fn.fnamemodify(program, ":t")
    if name:match("curses") or name:match("tty") or name == "pinentry" then
      vim.health.warn("gpg-agent uses a terminal pinentry (" .. program .. ")", {
        "It draws over Neovim's screen and steals keystrokes.",
        'Use passphrase.source = "prompt" or "op" (recommended), or set '
          .. "pinentry-program to a GUI pinentry (e.g. pinentry-mac) in gpg-agent.conf",
      })
    else
      vim.health.ok("gpg-agent pinentry: " .. program)
    end
  else
    if agent_option("no-allow-loopback-pinentry") then
      vim.health.error("gpg-agent has no-allow-loopback-pinentry set", {
        "Remove it from gpg-agent.conf; gpg.nvim passes the passphrase via loopback",
      })
    else
      vim.health.ok("gpg-agent allows loopback pinentry (no external pinentry is launched)")
    end
  end

  local ttl = agent_option("default-cache-ttl")
  local max_ttl = agent_option("max-cache-ttl")
  if ttl or max_ttl then
    vim.health.info(
      string.format(
        "gpg-agent caches passphrases for %ss after last use, at most %ss "
          .. "(default-cache-ttl / max-cache-ttl in gpg-agent.conf)",
        ttl or "?",
        max_ttl or "?"
      )
    )
  end
  local cache_ttl = p.cache_ttl or 0
  if cache_ttl ~= 0 then
    vim.health.info(
      "Neovim also caches the passphrase " .. (cache_ttl < 0 and "until exit" or ("for " .. cache_ttl .. "s"))
    )
  end
end

function M.check()
  vim.health.start("gpg.nvim")

  local gpg = require("gpg")
  local binary = gpg.config.gpg_binary_path

  -- Check GPG binary
  if vim.fn.executable(binary) == 1 then
    local version = capture({ binary, "--version" }) or ""
    local first_line = vim.split(version, "\n")[1] or "unknown"
    vim.health.ok("GPG found: " .. first_line)
  else
    vim.health.error("GPG not found: " .. binary, {
      "Install GPG or set gpg_binary_path option",
    })
    return
  end

  -- Check for default key
  local keys = capture({ binary, "--list-secret-keys", "--keyid-format=long" })
  if keys and keys ~= "" then
    vim.health.ok("GPG secret key available")
  else
    vim.health.warn("No GPG secret key found", {
      "Run: gpg --full-generate-key",
    })
  end

  -- Check recipient config
  if gpg.config.default_recipient then
    vim.health.info("Recipient: " .. gpg.config.default_recipient)
  else
    vim.health.info("Using default recipient (--default-recipient-self)")
  end

  check_passphrase(gpg)
end

return M

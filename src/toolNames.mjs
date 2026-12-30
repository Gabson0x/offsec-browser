/**
 * Cross-tool name constants — after chrome-devtools-mcp's tools/toolNames.ts:
 * tool descriptions name their exact siblings so the model does not hallucinate
 * near-miss names ("take_screenshot" vs "screenshot").
 */
export const TOOL_NAMES = {
  // launch / lifecycle
  BROWSER_START: "browser_start",
  PROFILE_LAUNCH: "profile_launch",
  PROFILES_LIST: "profiles_list",
  BROWSER_CLOSE: "browser_close",
  // navigation / reading
  GOTO: "goto",
  WAIT_FOR: "wait_for",
  HTML: "html",
  SCREENSHOT: "screenshot",
  SNAPSHOT: "snapshot",
  EVALUATE: "evaluate",
  // console / network
  CONSOLE: "console",
  NETWORK: "network",
  NETWORK_EXPORT: "network_export",
  // interaction
  CLICK: "click",
  FILL: "fill",
  PRESS_KEY: "press_key",
  HOVER: "hover",
  DRAG: "drag",
  UPLOAD_FILE: "upload_file",
  HANDLE_DIALOG: "handle_dialog",
  FORM_FILL_SUBMIT: "form_fill_submit",
  EMULATE: "emulate",
  // request tampering / replay
  INTERCEPT: "intercept",
  REPLAY: "replay",
  COMPARE_REQUEST: "compare_request",
  // state / identity
  COOKIES: "cookies",
  LOCAL_STORAGE: "local_storage",
  CONTEXT_OPEN: "context_open",
  CONTEXT_USE: "context_use",
  CONTEXT_LIST: "context_list",
  CONTEXT_CLOSE: "context_close",
  SESSION_SNAPSHOT: "session_snapshot",
  SESSION_RESTORE: "session_restore",
  VAULT: "vault",
  POST_MESSAGE: "post_message",
  // offsec batteries
  SEARCH_TRAFFIC: "search_traffic",
  AUTO_RECON: "auto_recon",
  TAINT_SCAN: "taint_scan",
  XSS_REFLECTION_PROBE: "xss_reflection_probe",
  // X11 / Wayland keyboard automation (OS-level, outside the browser DOM)
  KEYBOARD_STATUS: "keyboard_status",
  KEYBOARD_TYPE: "keyboard_type",
  KEYBOARD_KEY: "keyboard_key",
};

/** All tool names in declaration order (used by contract tests + gen-docs). */
export const ALL_TOOL_NAMES = Object.values(TOOL_NAMES);
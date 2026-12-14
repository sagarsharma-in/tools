// Settings for the tools backend. Edit these if you run your own copy.
export const CONFIG = {
  // The domain that receives test emails for the live email test
  LIVE_TEST_EMAIL_DOMAIN: "tools.sagarsharma.in",

  PRIVACY_PAGE_URL: "https://www.sagarsharma.in/privacy",
  GITHUB_REPO_URL: "https://github.com/sagarsharma-in/kitcat-tools",
  FAVICON_URL: "https://www.sagarsharma.in/favicon.svg",
};

// Used for test emails when the EMAIL_TESTS KV store isn't connected (for example, when testing locally)
export const MEMORY_EMAIL_STORE = new Map();

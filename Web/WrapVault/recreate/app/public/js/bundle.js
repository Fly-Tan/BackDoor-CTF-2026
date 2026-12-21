/* WrapVault bundle — the three hidden API URLs are atob()-obfuscated in the
 * original; here they are kept readable with a comment for study. */
const HIDDEN = {
  snapshot: '/api/v1/recaps/snapshot',  // atob('L2FwaS92MS9yZWNhcHMvc25hcHNob3Q=')
  report: '/api/v1/recaps/report',      // atob('L2FwaS92MS9yZWNhcHMvcmVwb3J0')
  export: '/api/v1/recaps/export',      // atob('L2FwaS92MS9yZWNhcHMvZXhwb3J0')
};
// No UI button points at these. They are only called by a creator-role session.

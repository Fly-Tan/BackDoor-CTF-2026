const sanitizeHtml = require('sanitize-html');
const OPTS = {
  allowedTags: ['b','i','em','strong','a','p','br','h1','h2','h3','label','input','form','ul','ol','li','style'],
  allowedAttributes: {},
  allowVulnerableTags: true,
};
module.exports = { OPTS, sanitizeForm: (html) => sanitizeHtml(String(html||''), OPTS) };

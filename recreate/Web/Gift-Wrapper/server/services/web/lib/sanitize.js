import { JSDOM } from 'jsdom';
import createDOMPurify from 'dompurify';

const purify = createDOMPurify(new JSDOM('').window);

export const version = purify.version;
export const clean = (raw) =>
  purify.sanitize(raw, { RETURN_DOM: true, RETURN_DOM_FRAGMENT: true });

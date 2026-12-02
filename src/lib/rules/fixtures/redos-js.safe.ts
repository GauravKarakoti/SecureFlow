export const SAFE_EMAIL_REGEX = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

export const SAFE_DOMAIN_REGEX = /^(?:[a-z0-9-]+\.)+[a-z]{2,}$/;

export const SAFE_DATE_REGEX = new RegExp("^\\d{4}-\\d{2}-\\d{2}$");

export const SAFE_PROTOCOL_REGEX = /(http|https):\/\/[a-z0-9.-]+/;

export function computeRatio(a: number, b: number, c: number) {
  return a / b / c;
}

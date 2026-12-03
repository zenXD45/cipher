const enc = new TextEncoder();

function normalize(value) {
  return String(value ?? '').trim().toLowerCase();
}

// 12 groups of 5 decimal digits derived from SHA-256 of the two sorted fingerprints.
export async function safetyNumber(a, b) {
  const [first, second] = [normalize(a), normalize(b)].sort();
  if (!first || !second) throw new Error('Two fingerprints are required');
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(`${first}:${second}`));
  const bytes = new Uint8Array(digest);
  let digits = '';
  for (let i = 0; i < 30; i += 1) digits += String(bytes[i] % 100).padStart(2, '0');
  return digits.match(/.{5}/g).join(' ');
}

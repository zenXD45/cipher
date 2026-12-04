const encoder = new TextEncoder();

// Length-prefixed canonical encoding: each field is "<utf8ByteLength>:<field>",
// concatenated, so adjacent fields can never be confused (["a\nb"] vs ["a","b"]).
export function canon(...fields) {
  let out = '';
  for (const field of fields) {
    out += encoder.encode(field).length + ':' + field;
  }
  return out;
}

function hex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export async function sha256Hex(data) {
  const bytes = typeof data === 'string' ? encoder.encode(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return hex(new Uint8Array(digest));
}

// A base64 value is canonical when re-encoding its decoded bytes yields the
// same string; this rejects unpadded and non-normalized encodings.
export function canonicalB64(value) {
  let roundtrip;
  try {
    roundtrip = btoa(atob(value));
  } catch {
    roundtrip = null;
  }
  if (roundtrip !== value) {
    throw new Error('non-canonical base64');
  }
  return value;
}

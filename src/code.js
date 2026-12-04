const getRequestHeader = require('getRequestHeader');

// True for an IPv6 group that is zero in any notation: '', '0' ... '0000'
const isZeroGroup = (group) => {
  return group === '' || group === '0' || group === '00' ||
    group === '000' || group === '0000';
};

// IPv4: zero the last octet
// 217.210.13.248 -> 217.210.13.0
const anonymizeIpv4 = (ip) => {
  const octets = ip.split('.');
  if (octets.length !== 4) return undefined;
  octets[3] = '0';
  return octets.join('.');
};

// IPv6: keep the first 48 bits (three groups) and zero the last 80
// 2600:3c03::f03c:93ff:fefa:21f4 -> 2600:3c03::
const anonymizeIpv6 = (ip) => {
  let groups;
  const gap = ip.indexOf('::');

  if (gap === -1) {
    // Uncompressed address, must have all eight groups
    groups = ip.split(':');
    if (groups.length !== 8) return undefined;
  } else {
    // Only one '::' is allowed in an address
    if (gap !== ip.lastIndexOf('::')) return undefined;

    const head = ip.substring(0, gap);
    const tail = ip.substring(gap + 2);
    const headGroups = head ? head.split(':') : [];
    const tailGroups = tail ? tail.split(':') : [];

    // An embedded IPv4 tail (::ffff:1.2.3.4) takes up two groups
    const tailSize = tailGroups.length + (tail.indexOf('.') !== -1 ? 1 : 0);

    // Expand '::' into the zero groups it stands for
    const missing = 8 - headGroups.length - tailSize;
    if (missing < 1) return undefined;
    groups = headGroups;
    for (let i = 0; i < missing; i++) groups.push('0');
    groups = groups.concat(tailGroups);
  }

  // Keep the first three groups and drop trailing zero groups,
  // since the closing '::' already represents them
  const kept = groups.slice(0, 3);
  while (kept.length && isZeroGroup(kept[kept.length - 1])) kept.pop();

  return kept.join(':') + '::';
};

// Prefer x-client-ip (Azure sets it without a port).
// Fall back to x-forwarded-for, which carries a port on Azure.
let ip = getRequestHeader('x-client-ip') || getRequestHeader('x-forwarded-for');

// Neither header present
if (typeof ip !== 'string') return undefined;

// Azure appends the real address last when a client sends its own
// header, so keep only the last comma-separated entry
const parts = ip.split(',');
ip = parts[parts.length - 1].trim();

if (ip.charAt(0) === '[') {
  // Bracketed IPv6, with or without port:
  // [2600:3c03::1]:58386 -> 2600:3c03::1
  const end = ip.indexOf(']');
  if (end !== -1) ip = ip.substring(1, end);
} else {
  // IPv4 with port, needed for the x-forwarded-for fallback:
  // 217.210.13.248:57995 -> 217.210.13.248
  // Only applies when there are dots and exactly one colon, so bare
  // IPv6 addresses (multiple colons) are left alone
  const colon = ip.indexOf(':');
  if (ip.indexOf('.') !== -1 && colon !== -1 && colon === ip.lastIndexOf(':')) {
    ip = ip.substring(0, colon);
  }
}

// Return the full address unless the Anonymize IP field is checked
if (!data.anonymize) return ip;

// Any value with a colon is treated as IPv6, everything else as IPv4.
// A value that cannot be parsed returns undefined so that a full
// address is never passed on by mistake.
return ip.indexOf(':') !== -1 ? anonymizeIpv6(ip) : anonymizeIpv4(ip);

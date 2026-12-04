// ============================================================================
// 0 - SETUP
// ============================================================================
// Mocks getRequestHeader so each test can supply its own headers.
// Headers not listed return undefined, like a missing header.
const mockHeaders = (headers) => {
  mock('getRequestHeader', (name) => headers[name]);
};

// ============================================================================
// 1 - IPv4 from x-client-ip is returned unchanged
// ============================================================================
mockHeaders({
  'x-client-ip': '217.210.13.248',
  'x-forwarded-for': '217.210.13.248:57995'
});

const result = runCode({});

assertThat(result).isEqualTo('217.210.13.248');

// ============================================================================
// 2 - Bracketed IPv6 from x-client-ip has brackets removed
// ============================================================================
mockHeaders({
  'x-client-ip': '[2600:3c03::f03c:93ff:fefa:21f4]',
  'x-forwarded-for': '[2600:3c03::f03c:93ff:fefa:21f4]:58386'
});

const result = runCode({});

assertThat(result).isEqualTo('2600:3c03::f03c:93ff:fefa:21f4');

// ============================================================================
// 3 - Bare IPv6 is returned unchanged
// ============================================================================
mockHeaders({
  'x-client-ip': '2600:3c03::f03c:93ff:fefa:21f4'
});

const result = runCode({});

assertThat(result).isEqualTo('2600:3c03::f03c:93ff:fefa:21f4');

// ============================================================================
// 4 - List in x-client-ip returns the last entry
// ============================================================================
// Client sent its own X-Client-Ip, Azure appended the real address
mockHeaders({
  'x-client-ip': '2001:db8::1, 217.210.13.248'
});

const result = runCode({});

assertThat(result).isEqualTo('217.210.13.248');

// ============================================================================
// 5 - List ending in a bracketed IPv6 returns it without brackets
// ============================================================================
mockHeaders({
  'x-client-ip': '203.0.113.7, [2600:3c03::f03c:93ff:fefa:21f4]'
});

const result = runCode({});

assertThat(result).isEqualTo('2600:3c03::f03c:93ff:fefa:21f4');

// ============================================================================
// 6 - Falls back to x-forwarded-for and strips the IPv4 port
// ============================================================================
mockHeaders({
  'x-forwarded-for': '217.210.13.248:57995'
});

const result = runCode({});

assertThat(result).isEqualTo('217.210.13.248');

// ============================================================================
// 7 - Falls back to x-forwarded-for and strips brackets and port from IPv6
// ============================================================================
mockHeaders({
  'x-forwarded-for': '[2600:3c03::f03c:93ff:fefa:21f4]:58386'
});

const result = runCode({});

assertThat(result).isEqualTo('2600:3c03::f03c:93ff:fefa:21f4');

// ============================================================================
// 8 - Fallback list returns the last entry without port
// ============================================================================
mockHeaders({
  'x-forwarded-for': '2001:db8::1, 217.210.13.248:52956'
});

const result = runCode({});

assertThat(result).isEqualTo('217.210.13.248');

// ============================================================================
// 9 - Empty x-client-ip falls back to x-forwarded-for
// ============================================================================
mockHeaders({
  'x-client-ip': '',
  'x-forwarded-for': '217.210.13.248:57995'
});

const result = runCode({});

assertThat(result).isEqualTo('217.210.13.248');

// ============================================================================
// 10 - Returns undefined when both headers are missing
// ============================================================================
mockHeaders({});

const result = runCode({});

assertThat(result).isUndefined();

// ============================================================================
// 11 - Anonymize zeroes the last IPv4 octet
// ============================================================================
mockHeaders({
  'x-client-ip': '217.210.13.248'
});

const result = runCode({ anonymize: true });

assertThat(result).isEqualTo('217.210.13.0');

// ============================================================================
// 12 - Anonymize keeps the first three groups of a bracketed IPv6
// ============================================================================
mockHeaders({
  'x-client-ip': '[2600:3c03::f03c:93ff:fefa:21f4]'
});

const result = runCode({ anonymize: true });

assertThat(result).isEqualTo('2600:3c03::');

// ============================================================================
// 13 - Anonymize truncates an uncompressed IPv6
// ============================================================================
mockHeaders({
  'x-client-ip': '2001:db8:85a3:8d3:1319:8a2e:370:7348'
});

const result = runCode({ anonymize: true });

assertThat(result).isEqualTo('2001:db8:85a3::');

// ============================================================================
// 14 - Anonymize applies to the x-forwarded-for fallback with port
// ============================================================================
mockHeaders({
  'x-forwarded-for': '217.210.13.248:57995'
});

const result = runCode({ anonymize: true });

assertThat(result).isEqualTo('217.210.13.0');

// ============================================================================
// 15 - Anonymize applies to the IPv6 fallback with brackets and port
// ============================================================================
mockHeaders({
  'x-forwarded-for': '[2600:3c03::f03c:93ff:fefa:21f4]:58386'
});

const result = runCode({ anonymize: true });

assertThat(result).isEqualTo('2600:3c03::');

// ============================================================================
// 16 - Anonymize uses the last entry of a list
// ============================================================================
mockHeaders({
  'x-client-ip': '2001:db8::1, 217.210.13.248'
});

const result = runCode({ anonymize: true });

assertThat(result).isEqualTo('217.210.13.0');

// ============================================================================
// 17 - Anonymize reduces the IPv6 loopback to all zeros
// ============================================================================
mockHeaders({
  'x-client-ip': '::1'
});

const result = runCode({ anonymize: true });

assertThat(result).isEqualTo('::');

// ============================================================================
// 18 - Anonymize returns undefined for a value that is not an IP
// ============================================================================
mockHeaders({
  'x-client-ip': 'not-an-ip'
});

const result = runCode({ anonymize: true });

assertThat(result).isUndefined();

// ============================================================================
// 19 - Anonymize returns undefined for an IPv6 with two gaps
// ============================================================================
mockHeaders({
  'x-client-ip': '2001::db8::1'
});

const result = runCode({ anonymize: true });

assertThat(result).isUndefined();

// ============================================================================
// 20 - Anonymize returns undefined when both headers are missing
// ============================================================================
mockHeaders({});

const result = runCode({ anonymize: true });

assertThat(result).isUndefined();

// ============================================================================
// 21 - Unchecked anonymize returns the full IPv4
// ============================================================================
mockHeaders({
  'x-client-ip': '217.210.13.248'
});

const result = runCode({ anonymize: false });

assertThat(result).isEqualTo('217.210.13.248');

// ============================================================================
// 22 - Unchecked anonymize returns the full IPv6
// ============================================================================
mockHeaders({
  'x-client-ip': '[2600:3c03::f03c:93ff:fefa:21f4]'
});

const result = runCode({ anonymize: false });

assertThat(result).isEqualTo('2600:3c03::f03c:93ff:fefa:21f4');

___TERMS_OF_SERVICE___

By creating or modifying this file you agree to Google Tag Manager's Community
Template Gallery Developer Terms of Service available at
https://developers.google.com/tag-manager/gallery-tos (or such other URL as
Google may provide), as modified from time to time.


___INFO___

{
  "type": "MACRO",
  "id": "cvt_temp_public_id",
  "version": 1,
  "securityGroups": [],
  "displayName": "Azure Client IP",
  "categories": [
    "UTILITY"
  ],
  "description": "Handles the visitor\u0027s IP address in a server container hosted on Azure App Service. Returns an IP without port or IPv6 brackets.",
  "containerContexts": [
    "SERVER"
  ]
}


___TEMPLATE_PARAMETERS___

[
  {
    "type": "CHECKBOX",
    "name": "anonymize",
    "checkboxText": "Anonymize IP",
    "simpleValueType": true,
    "help": "Anonymize the IP address before it is returned. If the address cannot be read as an IP, nothing is returned. Uncheck to return the full address.\u003cbr\u003e\u003cbr\u003e\u003cstrong\u003eIPv4\u003c/strong\u003e\u003cbr\u003eThe last octet is set to 0.\u003cbr\u003e\u003ccode\u003e217.210.13.248\u003c/code\u003e → \u003ccode\u003e217.210.13.0\u003c/code\u003e\u003cbr\u003e\u003cbr\u003e\u003cstrong\u003eIPv6\u003c/strong\u003e\u003cbr\u003eOnly the first three groups are kept.\u003cbr\u003e\u003ccode\u003e2600:3c03:1:2:3:4:5:6\u003c/code\u003e → \u003ccode\u003e2600:3c03:1::\u003c/code\u003e",
    "alwaysInSummary": true,
    "defaultValue": true
  }
]


___SANDBOXED_JS_FOR_SERVER___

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


___SERVER_PERMISSIONS___

[
  {
    "instance": {
      "key": {
        "publicId": "read_request",
        "versionId": "1"
      },
      "param": [
        {
          "key": "headerWhitelist",
          "value": {
            "type": 2,
            "listItem": [
              {
                "type": 3,
                "mapKey": [
                  {
                    "type": 1,
                    "string": "headerName"
                  }
                ],
                "mapValue": [
                  {
                    "type": 1,
                    "string": "x-client-ip"
                  }
                ]
              },
              {
                "type": 3,
                "mapKey": [
                  {
                    "type": 1,
                    "string": "headerName"
                  }
                ],
                "mapValue": [
                  {
                    "type": 1,
                    "string": "x-forwarded-for"
                  }
                ]
              }
            ]
          }
        },
        {
          "key": "headersAllowed",
          "value": {
            "type": 8,
            "boolean": true
          }
        },
        {
          "key": "requestAccess",
          "value": {
            "type": 1,
            "string": "specific"
          }
        },
        {
          "key": "headerAccess",
          "value": {
            "type": 1,
            "string": "specific"
          }
        },
        {
          "key": "queryParameterAccess",
          "value": {
            "type": 1,
            "string": "any"
          }
        }
      ]
    },
    "clientAnnotations": {
      "isEditedByUser": true
    },
    "isRequired": true
  }
]


___TESTS___

scenarios:
- name: 1 - IPv4 from x-client-ip is returned unchanged
  code: |-
    mockHeaders({
      'x-client-ip': '217.210.13.248',
      'x-forwarded-for': '217.210.13.248:57995'
    });

    const result = runCode({});

    assertThat(result).isEqualTo('217.210.13.248');
- name: 2 - Bracketed IPv6 from x-client-ip has brackets removed
  code: |-
    mockHeaders({
      'x-client-ip': '[2600:3c03::f03c:93ff:fefa:21f4]',
      'x-forwarded-for': '[2600:3c03::f03c:93ff:fefa:21f4]:58386'
    });

    const result = runCode({});

    assertThat(result).isEqualTo('2600:3c03::f03c:93ff:fefa:21f4');
- name: 3 - Bare IPv6 is returned unchanged
  code: |-
    mockHeaders({
      'x-client-ip': '2600:3c03::f03c:93ff:fefa:21f4'
    });

    const result = runCode({});

    assertThat(result).isEqualTo('2600:3c03::f03c:93ff:fefa:21f4');
- name: 4 - List in x-client-ip returns the last entry
  code: |-
    // Client sent its own X-Client-Ip, Azure appended the real address
    mockHeaders({
      'x-client-ip': '2001:db8::1, 217.210.13.248'
    });

    const result = runCode({});

    assertThat(result).isEqualTo('217.210.13.248');
- name: 5 - List ending in a bracketed IPv6 returns it without brackets
  code: |-
    mockHeaders({
      'x-client-ip': '203.0.113.7, [2600:3c03::f03c:93ff:fefa:21f4]'
    });

    const result = runCode({});

    assertThat(result).isEqualTo('2600:3c03::f03c:93ff:fefa:21f4');
- name: 6 - Falls back to x-forwarded-for and strips the IPv4 port
  code: |-
    mockHeaders({
      'x-forwarded-for': '217.210.13.248:57995'
    });

    const result = runCode({});

    assertThat(result).isEqualTo('217.210.13.248');
- name: 7 - Falls back to x-forwarded-for and strips brackets and port from IPv6
  code: |-
    mockHeaders({
      'x-forwarded-for': '[2600:3c03::f03c:93ff:fefa:21f4]:58386'
    });

    const result = runCode({});

    assertThat(result).isEqualTo('2600:3c03::f03c:93ff:fefa:21f4');
- name: 8 - Fallback list returns the last entry without port
  code: |-
    mockHeaders({
      'x-forwarded-for': '2001:db8::1, 217.210.13.248:52956'
    });

    const result = runCode({});

    assertThat(result).isEqualTo('217.210.13.248');
- name: 9 - Empty x-client-ip falls back to x-forwarded-for
  code: |-
    mockHeaders({
      'x-client-ip': '',
      'x-forwarded-for': '217.210.13.248:57995'
    });

    const result = runCode({});

    assertThat(result).isEqualTo('217.210.13.248');
- name: 10 - Returns undefined when both headers are missing
  code: |-
    mockHeaders({});

    const result = runCode({});

    assertThat(result).isUndefined();
- name: 11 - Anonymize zeroes the last IPv4 octet
  code: |-
    mockHeaders({
      'x-client-ip': '217.210.13.248'
    });

    const result = runCode({ anonymize: true });

    assertThat(result).isEqualTo('217.210.13.0');
- name: 12 - Anonymize keeps the first three groups of a bracketed IPv6
  code: |-
    mockHeaders({
      'x-client-ip': '[2600:3c03::f03c:93ff:fefa:21f4]'
    });

    const result = runCode({ anonymize: true });

    assertThat(result).isEqualTo('2600:3c03::');
- name: 13 - Anonymize truncates an uncompressed IPv6
  code: |-
    mockHeaders({
      'x-client-ip': '2001:db8:85a3:8d3:1319:8a2e:370:7348'
    });

    const result = runCode({ anonymize: true });

    assertThat(result).isEqualTo('2001:db8:85a3::');
- name: 14 - Anonymize applies to the x-forwarded-for fallback with port
  code: |-
    mockHeaders({
      'x-forwarded-for': '217.210.13.248:57995'
    });

    const result = runCode({ anonymize: true });

    assertThat(result).isEqualTo('217.210.13.0');
- name: 15 - Anonymize applies to the IPv6 fallback with brackets and port
  code: |-
    mockHeaders({
      'x-forwarded-for': '[2600:3c03::f03c:93ff:fefa:21f4]:58386'
    });

    const result = runCode({ anonymize: true });

    assertThat(result).isEqualTo('2600:3c03::');
- name: 16 - Anonymize uses the last entry of a list
  code: |-
    mockHeaders({
      'x-client-ip': '2001:db8::1, 217.210.13.248'
    });

    const result = runCode({ anonymize: true });

    assertThat(result).isEqualTo('217.210.13.0');
- name: 17 - Anonymize reduces the IPv6 loopback to all zeros
  code: |-
    mockHeaders({
      'x-client-ip': '::1'
    });

    const result = runCode({ anonymize: true });

    assertThat(result).isEqualTo('::');
- name: 18 - Anonymize returns undefined for a value that is not an IP
  code: |-
    mockHeaders({
      'x-client-ip': 'not-an-ip'
    });

    const result = runCode({ anonymize: true });

    assertThat(result).isUndefined();
- name: 19 - Anonymize returns undefined for an IPv6 with two gaps
  code: |-
    mockHeaders({
      'x-client-ip': '2001::db8::1'
    });

    const result = runCode({ anonymize: true });

    assertThat(result).isUndefined();
- name: 20 - Anonymize returns undefined when both headers are missing
  code: |-
    mockHeaders({});

    const result = runCode({ anonymize: true });

    assertThat(result).isUndefined();
- name: 21 - Unchecked anonymize returns the full IPv4
  code: |-
    mockHeaders({
      'x-client-ip': '217.210.13.248'
    });

    const result = runCode({ anonymize: false });

    assertThat(result).isEqualTo('217.210.13.248');
- name: 22 - Unchecked anonymize returns the full IPv6
  code: |-
    mockHeaders({
      'x-client-ip': '[2600:3c03::f03c:93ff:fefa:21f4]'
    });

    const result = runCode({ anonymize: false });

    assertThat(result).isEqualTo('2600:3c03::f03c:93ff:fefa:21f4');
setup: |-
  // Mocks getRequestHeader so each test can supply its own headers.
  // Headers not listed return undefined, like a missing header.
  const mockHeaders = (headers) => {
    mock('getRequestHeader', (name) => headers[name]);
  };


___NOTES___

Created on 04/12/2026, 11:51:42

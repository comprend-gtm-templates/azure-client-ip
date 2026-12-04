# Azure Client IP

Returns the visitor's IP address in a server container hosted on Azure App Service, in a format that tags can use.

## Why it exists

Azure App Service passes the visitor's IP address in formats that tags cannot parse:

| Header | IPv4 | IPv6 |
| --- | --- | --- |
| `x-forwarded-for` | `217.210.13.248:57995` | `[2600:3c03::f03c:93ff:fefa:21f4]:58386` |
| `x-client-ip` | `217.210.13.248` | `[2600:3c03::f03c:93ff:fefa:21f4]` |

The port and the IPv6 brackets are the problem. When the Google Analytics 4 tag receives an address it cannot parse, it sends `_uip=::` and the hit carries no usable IP address.

Both headers can also hold a list. If a client sends its own header value, Azure keeps it and appends the real address last.

## What it does

1. Reads `x-client-ip`, and falls back to `x-forwarded-for` if it is missing or empty.
2. Keeps only the last entry of a comma-separated list, which is the one Azure added.
3. Removes the IPv6 brackets and the port.
4. Optionally shortens the address (see the field below).

Returns `undefined` if neither header is present.

| Input | Output |
| --- | --- |
| `217.210.13.248` | `217.210.13.248` |
| `217.210.13.248:57995` | `217.210.13.248` |
| `[2600:3c03::f03c:93ff:fefa:21f4]:58386` | `2600:3c03::f03c:93ff:fefa:21f4` |
| `2001:db8::1, 217.210.13.248` | `217.210.13.248` |

## Fields

| Field | Default | Effect |
| --- | --- | --- |
| Anonymize IP | Checked | Shortens the address before it is returned. IPv4: the last octet is set to 0 (`217.210.13.248` becomes `217.210.13.0`). IPv6: only the first three groups are kept (`2600:3c03:1:2:3:4:5:6` becomes `2600:3c03:1::`). An address that cannot be read as an IP returns `undefined`. |

## How to use it

Use the variable as the value of `ip_override` in a transformation, so every tag that reads that field gets the cleaned address.

Note that Anonymize IP then applies to all of those tags, not only Google Analytics 4. The Google Analytics 4 tag shortens the address on its own, so leave the field unchecked if other tags need the full address.

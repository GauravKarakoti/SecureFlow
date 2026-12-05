import re

SAFE_SLUG_PATTERN = re.compile(r"^[a-z0-9_-]{3,32}$")
SAFE_DOMAIN_PATTERN = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}$")
SAFE_HEADER_PATTERN = re.match(r"^Bearer\s+[A-Za-z0-9._-]+$", "Bearer abc")
SAFE_ATOMIC_GROUP = re.compile(r"^(?>a+)+$")
SAFE_DISJOINT_ALT = re.compile(r"^(?:foo|bar)+$")

import re

NESTED_GROUP_PATTERN = re.compile(r"^(a+)+$")
OVERLAP_ALT_PATTERN = re.compile(r"^([a-z]|[a-z0-9])+$")
DOTTED_WILDCARD = re.match("prefix\\s*\\s+end", "test")
SEARCH_UNSAFE = re.search(r"([a-z]+\s*)+", "abc")

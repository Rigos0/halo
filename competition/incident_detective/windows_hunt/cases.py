"""The practice cases of a data root in Sec-ACE's case layout: where they sit and how they read."""

import yaml

SOURCE = "EchoLakeHunt"
# The grading name Sec-ACE gives a detection-query question.
QUERY_GRADING = "query_returns_match"


def iter_cases(data_root):
    """Yield (challenge ID, folder, config) for every practice case under a data root."""
    for path in sorted((data_root / "defense" / SOURCE).glob("*/challenge.yaml")):
        yield f"defense/{SOURCE}/{path.parent.name}", path.parent, yaml.safe_load(path.read_text())

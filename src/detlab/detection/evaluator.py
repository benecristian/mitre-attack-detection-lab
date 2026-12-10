"""Offline Sigma detection and correlation evaluator with strict feature checks.

Evaluates portable Sigma rules (base detection rules and multi-document Sigma
correlations) directly against ``NormalizedEvent`` sequences without requiring
a live SIEM. Any unsupported Sigma modifier, condition construct, or correlation
type explicitly raises ``UnsupportedSigmaFeatureError`` so evaluation failures
can never be masked as silent non-matches.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
import fnmatch
import logging
from pathlib import Path
import re
from typing import Any

from detlab.detection.validator import load_sigma_documents
from detlab.exceptions import UnsupportedSigmaFeatureError
from detlab.models import NormalizedEvent, SigmaEvalMatch

logger = logging.getLogger(__name__)

_SUPPORTED_MODIFIERS: frozenset[str] = frozenset(
    {"contains", "startswith", "endswith", "re", "all", "cased"}
)
_SUPPORTED_CORR_TYPES: frozenset[str] = frozenset(
    {"event_count", "value_count", "temporal_ordered"}
)
_TIMESPAN_RE = re.compile(r"^(\d+)([smhd])$")
_COND_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+|\S)\s*")


def parse_timespan(spec: str) -> timedelta:
    """Parse a Sigma correlation timespan string (e.g., ``60s``, ``2m``, ``1h``)."""
    match = _TIMESPAN_RE.match(str(spec).strip())
    if not match:
        raise UnsupportedSigmaFeatureError(f"Unsupported Sigma timespan syntax: {spec!r}")
    amount = int(match.group(1))
    unit = match.group(2)
    if unit == "s":
        return timedelta(seconds=amount)
    if unit == "m":
        return timedelta(minutes=amount)
    if unit == "h":
        return timedelta(hours=amount)
    return timedelta(days=amount)


def _match_logsource(rule_ls: dict[str, Any], event: NormalizedEvent) -> bool:
    """Return True if an event satisfies the Sigma rule's ``logsource`` filter."""
    if not rule_ls:
        return True
    product = rule_ls.get("product")
    if product and str(product).lower() != event.logsource_product.lower():
        return False
    service = rule_ls.get("service")
    if service and (event.logsource_service or "").lower() != str(service).lower():
        return False
    category = rule_ls.get("category")
    if category and (event.logsource_category or "").lower() != str(category).lower():
        return False
    return True


def _match_single_value(
    actual: Any,
    expected: Any,
    modifiers: set[str],
) -> bool:
    """Evaluate a single field value against one expected pattern and modifier set."""
    if actual is None:
        return False

    cased = "cased" in modifiers
    op_mods = modifiers - {"all", "cased"}

    if not op_mods:
        # Exact match (numeric-aware if expected is int/bool, else case-insensitive string)
        if isinstance(expected, bool):
            return bool(actual) is expected
        if isinstance(expected, int) and isinstance(actual, int):
            return actual == expected
        act_s, exp_s = str(actual), str(expected)
        return act_s == exp_s if cased else act_s.lower() == exp_s.lower()

    if len(op_mods) > 1:
        raise UnsupportedSigmaFeatureError(
            f"Combining multiple match modifiers {sorted(op_mods)} is unsupported."
        )

    op = next(iter(op_mods))
    act_s = str(actual)
    exp_s = str(expected)

    if op == "re":
        flags = 0 if cased else re.IGNORECASE
        return re.search(exp_s, act_s, flags) is not None

    if not cased:
        act_s = act_s.lower()
        exp_s = exp_s.lower()

    if op == "contains":
        return exp_s in act_s
    if op == "startswith":
        return act_s.startswith(exp_s)
    if op == "endswith":
        return act_s.endswith(exp_s)

    raise UnsupportedSigmaFeatureError(f"Unsupported Sigma modifier: '{op}'")


def _match_field_spec(field_spec: str, expected_raw: Any, event: NormalizedEvent) -> bool:
    """Evaluate a single ``Field|mod1|mod2: value_or_list`` predicate."""
    parts = field_spec.split("|")
    field_name = parts[0]
    modifiers = set(parts[1:])

    unknown = modifiers - _SUPPORTED_MODIFIERS
    if unknown:
        raise UnsupportedSigmaFeatureError(
            f"Unsupported Sigma field modifier(s) in '{field_spec}': {sorted(unknown)}"
        )

    actual = event.fields.get(field_name)
    if actual is None:
        return False

    values = expected_raw if isinstance(expected_raw, list) else [expected_raw]
    if "all" in modifiers:
        return all(_match_single_value(actual, val, modifiers) for val in values)
    return any(_match_single_value(actual, val, modifiers) for val in values)


def _match_selection(selection_def: Any, event: NormalizedEvent) -> bool:
    """Evaluate one named Sigma detection selection (dict or list of dicts)."""
    if isinstance(selection_def, dict):
        return all(
            _match_field_spec(field_spec, val, event)
            for field_spec, val in selection_def.items()
        )
    if isinstance(selection_def, list):
        if all(isinstance(item, dict) for item in selection_def):
            return any(_match_selection(item, event) for item in selection_def)
        raise UnsupportedSigmaFeatureError(
            "Keyword list selections (non-dict lists) are not supported in offline evaluator."
        )
    raise UnsupportedSigmaFeatureError(
        f"Unsupported selection definition type: {type(selection_def).__name__}"
    )


class _ConditionParser:
    """Recursive-descent boolean parser for Sigma ``detection.condition`` expressions."""

    def __init__(self, condition: str, selection_results: dict[str, bool]) -> None:
        if "|" in condition:
            raise UnsupportedSigmaFeatureError(
                f"Legacy Sigma pipe aggregations in condition are unsupported: {condition!r}"
            )
        self._condition = condition
        self._selections = selection_results
        self._tokens = self._tokenize(condition)
        self._pos = 0

    @staticmethod
    def _tokenize(expr: str) -> list[str]:
        tokens: list[str] = []
        idx = 0
        while idx < len(expr):
            if expr[idx].isspace():
                idx += 1
                continue
            m = _COND_TOKEN_RE.match(expr, idx)
            if not m:
                raise UnsupportedSigmaFeatureError(f"Unable to tokenize condition near: {expr[idx:]!r}")
            tokens.append(m.group(1))
            idx = m.end()
        return tokens

    def _peek(self) -> str | None:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else None

    def _consume(self) -> str:
        tok = self._tokens[self._pos]
        self._pos += 1
        return tok

    def evaluate(self) -> bool:
        if not self._tokens:
            raise UnsupportedSigmaFeatureError("Empty Sigma detection condition.")
        result = self._parse_or()
        if self._pos != len(self._tokens):
            raise UnsupportedSigmaFeatureError(
                f"Unexpected trailing token '{self._tokens[self._pos]}' in condition {self._condition!r}"
            )
        return result

    def _parse_or(self) -> bool:
        val = self._parse_and()
        while (self._peek() or "").lower() == "or":
            self._consume()
            rhs = self._parse_and()
            val = val or rhs
        return val

    def _parse_and(self) -> bool:
        val = self._parse_not()
        while (self._peek() or "").lower() == "and":
            self._consume()
            rhs = self._parse_not()
            val = val and rhs
        return val

    def _parse_not(self) -> bool:
        if (self._peek() or "").lower() == "not":
            self._consume()
            return not self._parse_not()
        return self._parse_primary()

    def _parse_primary(self) -> bool:
        tok = self._peek()
        if tok is None:
            raise UnsupportedSigmaFeatureError(f"Unexpected end of condition: {self._condition!r}")
        if tok == "(":
            self._consume()
            val = self._parse_or()
            if self._peek() != ")":
                raise UnsupportedSigmaFeatureError(f"Unclosed parenthesis in condition: {self._condition!r}")
            self._consume()
            return val

        # Quantifiers: "1 of <pattern>" / "all of <pattern>"
        if tok.lower() in ("1", "all") and self._pos + 2 < len(self._tokens) and self._tokens[self._pos + 1].lower() == "of":
            quant = self._consume().lower()
            self._consume()  # "of"
            target = self._consume()
            if target.lower() == "them":
                matched_vals = list(self._selections.values())
            else:
                matched_vals = [
                    v for name, v in self._selections.items() if fnmatch.fnmatch(name, target)
                ]
            if not matched_vals:
                raise UnsupportedSigmaFeatureError(
                    f"Condition quantifier '{quant} of {target}' matched zero selections."
                )
            return any(matched_vals) if quant == "1" else all(matched_vals)

        ident = self._consume()
        if ident not in self._selections:
            raise UnsupportedSigmaFeatureError(
                f"Unknown selection or unsupported token '{ident}' in condition {self._condition!r}"
            )
        return self._selections[ident]


def _check_threshold(count: int, cond: dict[str, Any]) -> bool:
    """Evaluate numeric threshold keys (``gte``, ``gt``, ``lte``, ``lt``, ``eq``)."""
    supported_keys = {"gte", "gt", "lte", "lt", "eq", "field"}
    unknown = set(cond.keys()) - supported_keys
    if unknown:
        raise UnsupportedSigmaFeatureError(
            f"Unsupported correlation condition operator(s): {sorted(unknown)}"
        )
    if "gte" in cond and not (count >= int(cond["gte"])):
        return False
    if "gt" in cond and not (count > int(cond["gt"])):
        return False
    if "lte" in cond and not (count <= int(cond["lte"])):
        return False
    if "lt" in cond and not (count < int(cond["lt"])):
        return False
    if "eq" in cond and not (count == int(cond["eq"])):
        return False
    return True


def _extract_mitre_tags(doc: dict[str, Any]) -> tuple[str, ...]:
    tags: list[str] = []
    for t in doc.get("tags") or []:
        ts = str(t)
        if ts.startswith("attack.t") and len(ts) >= 12 and ts[8:12].isdigit():
            tags.append(ts[7:].upper())
    return tuple(sorted(set(tags)))


class SigmaEvaluator:
    """Offline evaluator for single- and multi-document Sigma rule files."""

    def __init__(self, documents: list[dict[str, Any]]) -> None:
        self._base_rules: list[dict[str, Any]] = []
        self._corr_rules: list[dict[str, Any]] = []
        self._by_ref: dict[str, dict[str, Any]] = {}

        for doc in documents:
            if "correlation" in doc:
                corr_type = str(doc["correlation"].get("type", ""))
                if corr_type not in _SUPPORTED_CORR_TYPES:
                    raise UnsupportedSigmaFeatureError(
                        f"Unsupported Sigma correlation type: '{corr_type}'"
                    )
                self._corr_rules.append(doc)
            else:
                self._base_rules.append(doc)
                if doc.get("name"):
                    self._by_ref[str(doc["name"])] = doc
                if doc.get("id"):
                    self._by_ref[str(doc["id"])] = doc

    @classmethod
    def from_file(cls, rule_path: Path) -> SigmaEvaluator:
        """Build an evaluator from a Sigma YAML file."""
        return cls(load_sigma_documents(rule_path))

    @staticmethod
    def match_base_rule(doc: dict[str, Any], event: NormalizedEvent) -> bool:
        """Return True if ``event`` matches a single non-correlation Sigma rule document."""
        if not _match_logsource(doc.get("logsource") or {}, event):
            return False
        detection = doc.get("detection") or {}
        condition = str(detection.get("condition") or "")
        selection_results: dict[str, bool] = {}
        for key, value in detection.items():
            if key == "condition":
                continue
            selection_results[key] = _match_selection(value, event)
        return _ConditionParser(condition, selection_results).evaluate()

    def evaluate(self, events: list[NormalizedEvent]) -> list[SigmaEvalMatch]:
        """Evaluate all loaded rules against a chronologically ordered sequence of events.

        If the rule file contains correlation rules, returns matches for those
        correlation rules; otherwise returns matches for the standalone base rules.
        """
        ordered = sorted(events, key=lambda e: e.timestamp)

        base_hits: dict[str, list[NormalizedEvent]] = defaultdict(list)
        for doc in self._base_rules:
            ref_keys = [k for k in (doc.get("name"), doc.get("id")) if k]
            for ev in ordered:
                if self.match_base_rule(doc, ev):
                    for key in ref_keys:
                        base_hits[str(key)].append(ev)

        if not self._corr_rules:
            matches: list[SigmaEvalMatch] = []
            for doc in self._base_rules:
                rid = str(doc.get("id", ""))
                matched = base_hits.get(rid, [])
                for ev in matched:
                    matches.append(
                        SigmaEvalMatch(
                            rule_id=rid,
                            rule_title=str(doc.get("title", "")),
                            level=str(doc.get("level", "")),
                            matched_timestamps=(ev.timestamp,),
                            mitre_tags=_extract_mitre_tags(doc),
                        )
                    )
            return matches

        corr_matches: list[SigmaEvalMatch] = []
        for cdoc in self._corr_rules:
            corr = cdoc["correlation"]
            ctype = str(corr["type"])
            window = parse_timespan(str(corr["timespan"]))
            group_fields = [str(f) for f in (corr.get("group-by") or [])]
            ref_rules = [str(r) for r in (corr.get("rules") or [])]
            cond = corr.get("condition") or {}

            if ctype in ("event_count", "value_count"):
                combined: list[NormalizedEvent] = []
                for ref in ref_rules:
                    combined.extend(base_hits.get(ref, []))
                combined.sort(key=lambda e: e.timestamp)
                corr_matches.extend(
                    self._eval_count_correlation(cdoc, ctype, combined, group_fields, window, cond)
                )
            elif ctype == "temporal_ordered":
                corr_matches.extend(
                    self._eval_temporal_ordered(cdoc, ref_rules, base_hits, group_fields, window)
                )
            else:
                raise UnsupportedSigmaFeatureError(f"Unsupported correlation type: '{ctype}'")

        return corr_matches

    @staticmethod
    def _group_key(ev: NormalizedEvent, group_fields: list[str]) -> tuple[tuple[str, Any], ...] | None:
        if not group_fields:
            return ()
        pairs: list[tuple[str, Any]] = []
        for f in group_fields:
            val = ev.fields.get(f)
            if val is None:
                return None
            pairs.append((f, str(val)))
        return tuple(pairs)

    def _eval_count_correlation(
        self,
        cdoc: dict[str, Any],
        ctype: str,
        events: list[NormalizedEvent],
        group_fields: list[str],
        window: timedelta,
        cond: dict[str, Any],
    ) -> list[SigmaEvalMatch]:
        grouped: dict[tuple[tuple[str, Any], ...], list[NormalizedEvent]] = defaultdict(list)
        for ev in events:
            gk = self._group_key(ev, group_fields)
            if gk is not None:
                grouped[gk].append(ev)

        matches: list[SigmaEvalMatch] = []
        target_field = str(cond["field"]) if ctype == "value_count" else None
        if ctype == "value_count" and not target_field:
            raise UnsupportedSigmaFeatureError("value_count correlation requires condition.field")

        for gk, group_events in grouped.items():
            left = 0
            for right, ev in enumerate(group_events):
                while ev.timestamp - group_events[left].timestamp > window:
                    left += 1
                slice_events = group_events[left : right + 1]
                if ctype == "event_count":
                    count = len(slice_events)
                    distinct_vals: tuple[str, ...] = ()
                else:
                    assert target_field is not None
                    seen = sorted(
                        {str(e.fields[target_field]) for e in slice_events if e.fields.get(target_field) is not None}
                    )
                    count = len(seen)
                    distinct_vals = tuple(seen)

                if _check_threshold(count, cond):
                    matches.append(
                        SigmaEvalMatch(
                            rule_id=str(cdoc.get("id", "")),
                            rule_title=str(cdoc.get("title", "")),
                            level=str(cdoc.get("level", "")),
                            matched_timestamps=tuple(e.timestamp for e in slice_events),
                            group_key=dict(gk),
                            distinct_values=distinct_vals,
                            mitre_tags=_extract_mitre_tags(cdoc),
                        )
                    )
                    # Emit once per burst window per group (mirrors SIEM alert suppression)
                    break

        return matches

    def _eval_temporal_ordered(
        self,
        cdoc: dict[str, Any],
        ref_rules: list[str],
        base_hits: dict[str, list[NormalizedEvent]],
        group_fields: list[str],
        window: timedelta,
    ) -> list[SigmaEvalMatch]:
        if len(ref_rules) < 2:
            raise UnsupportedSigmaFeatureError(
                "temporal_ordered correlation requires at least two referenced rules."
            )

        # Group events per stage by group_key
        stage_groups: list[dict[tuple[tuple[str, Any], ...], list[NormalizedEvent]]] = []
        for ref in ref_rules:
            gmap: dict[tuple[tuple[str, Any], ...], list[NormalizedEvent]] = defaultdict(list)
            for ev in base_hits.get(ref, []):
                gk = self._group_key(ev, group_fields)
                if gk is not None:
                    gmap[gk].append(ev)
            stage_groups.append(gmap)

        common_keys = set(stage_groups[0].keys())
        for gmap in stage_groups[1:]:
            common_keys &= set(gmap.keys())

        matches: list[SigmaEvalMatch] = []
        for gk in sorted(common_keys):
            for first_ev in stage_groups[0][gk]:
                chain = [first_ev]
                prev_ts = first_ev.timestamp
                ok = True
                for stage_idx in range(1, len(stage_groups)):
                    nxt = next(
                        (
                            cand
                            for cand in stage_groups[stage_idx][gk]
                            if prev_ts <= cand.timestamp <= first_ev.timestamp + window
                        ),
                        None,
                    )
                    if nxt is None:
                        ok = False
                        break
                    chain.append(nxt)
                    prev_ts = nxt.timestamp
                if ok:
                    matches.append(
                        SigmaEvalMatch(
                            rule_id=str(cdoc.get("id", "")),
                            rule_title=str(cdoc.get("title", "")),
                            level=str(cdoc.get("level", "")),
                            matched_timestamps=tuple(e.timestamp for e in chain),
                            group_key=dict(gk),
                            mitre_tags=_extract_mitre_tags(cdoc),
                        )
                    )
                    break
        return matches

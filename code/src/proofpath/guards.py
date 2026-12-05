"""Plan task 5.2: guard detection per path (F17).

Guards come from four places, all checked for one route at a time:
  * code on the route, before the flagged line: authorization checks, allowlists, encoders /
    sanitizers, validators, canonicalisers (with containment);
  * method or class annotations on the route (@PreAuthorize, @Secured, @RolesAllowed);
  * the HTTP security chain that matches the route (requestMatchers / anyRequest), including
    chains switched on and off by @ConditionalOnProperty / @Profile;
  * servlet filters registered for the route's URL pattern.
Which guard kinds count depends on the weakness (CWE): a login check does not stop an
authorization flaw, a role check does not stop access to another user's object.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from proofpath.authorization import ResourceScope, policy_scope, statement_reaches_step
from proofpath.callgraph import CodeIndex, EntryPoint, mkey
from proofpath.engine_config import ENGINE
from proofpath.javaindex import MethodDecl, TypeDecl
from proofpath.models import CodeLocation, GuardKind, GuardResult, GuardStatus

K = GuardKind
# Which guard kinds protect against which weakness: code/src/data/engine_config.yaml.
AUTHZ_CWES = set(ENGINE.authorization_cwes)
RELEVANT: dict[str, set[GuardKind]] = {c: set(kinds) for c, kinds in ENGINE.relevant_guards.items()}
DEFAULT_RELEVANT = set(ENGINE.default_relevant_guards)

_DENY_THROW = re.compile(r"\bthrow\s+new\s+(\w*(?:AccessDenied|Forbidden|Unauthori[sz]ed|Authentication|"
                         r"Authorization|Security|Permission|NotAllowed)\w*)\s*\(")
_DENY_STATUS = re.compile(r"\b(?:sendError|setStatus)\s*\(\s*(?:HttpServletResponse\.SC_(?:UNAUTHORIZED|FORBIDDEN)|"
                          r"40[13]|HttpStatus\.(?:UNAUTHORIZED|FORBIDDEN))")
_ANY_THROW = re.compile(r"\bthrow\s+new\s+(\w+)\s*\(")
_CHECK_NAME = re.compile(r"^(require|assert|check|verify|authori[sz]e|ensure|can|is(?:Allowed|Permitted|Authori[sz]ed))",
                         re.I)
_ENCODER_NAME = re.compile(r"^(escape|encode|sanitize|sanitise|htmlEscape|for(?:Html|JavaScript|Uri|Xml)\w*|clean)",
                           re.I)
_CANON_NAME = {"normalize", "toRealPath", "getCanonicalPath", "getCanonicalFile"}
_CONST_COLLECTION = re.compile(r"\b(?:Set|Map|List|EnumSet|ImmutableSet|ImmutableMap)\s*\.\s*(?:of|copyOf|ofEntries)\b"
                               r"|\bnew\s+(?:Hash|Tree|Linked)?(?:Set|Map)\b|\bArrays\.asList\b")
_LOOKUP = re.compile(r"\b(\w+)\s*\.\s*(contains|containsKey|get|getOrDefault)\s*\(")


def relevant_kinds(cwe: Optional[str]) -> set[GuardKind]:
    return RELEVANT.get(str(cwe or "").removeprefix("CWE-"), DEFAULT_RELEVANT)


def denies_access(ix: CodeIndex, m: MethodDecl, depth: int = 2, seen: Optional[set] = None) -> Optional[str]:
    """If calling `m` can stop the request with an access error, say how (else None)."""
    seen = seen if seen is not None else set()
    if mkey(m) in seen:
        return None
    seen.add(mkey(m))
    hit = _DENY_THROW.search(m.body)
    if hit:
        return f"{m.qualified} throws {hit.group(1)} when the check fails"
    if _DENY_STATUS.search(m.body):
        return f"{m.qualified} rejects the request with HTTP 401/403"
    if depth > 0:
        for edge in ix.callees.get(mkey(m), []):
            why = denies_access(ix, edge.callee, depth - 1, seen)
            if why:
                return f"{m.qualified} calls {why}"
    return None


def _loc(m: MethodDecl, line: int) -> CodeLocation:
    return CodeLocation(file_path=m.file, start_line=line, symbol=m.qualified)


def _body_lines(m: MethodDecl, upto: int) -> list[tuple[int, str]]:
    return [(m.start_line + k, t) for k, t in enumerate(m.body.splitlines()) if m.start_line + k <= upto]


# ---------------------------------------------------------------------- code on the route


def hop_guards(ix: CodeIndex, hop: MethodDecl, next_line: int, cwe: Optional[str],
               is_target: bool = False, gap_limit: Optional[int] = None,
               next_hop: Optional[MethodDecl] = None,
               resource_scope: ResourceScope | None = None) -> tuple[list[GuardResult], list[str]]:
    """Guards in `hop` that run before line `next_line` (the call to the next hop, or the flagged line).

    Calls on the same line as the next hop count as "before" (they are its arguments), except
    unresolved calls on the flagged line itself, which may be the flagged sink.
    """
    guards: list[GuardResult] = []
    gaps: list[str] = []
    unresolved = {(c.line, c.name): g for c, g in ix.call_gaps.get(mkey(hop), [])}
    for e in ix.callees.get(mkey(hop), []):
        why = denies_access(ix, e.callee)
        if why and e.line < next_line:
            status, evidence = GuardStatus.PRESENT, ""
            if resource_scope is not None:
                status, evidence = policy_scope(e, resource_scope)
                if status is GuardStatus.PRESENT and not statement_reaches_step(hop, e.line, next_line):
                    status = GuardStatus.UNKNOWN
                    evidence = f"Could not show that {e.callee.qualified} runs on every branch reaching this step."
            reason = evidence if status is not GuardStatus.PRESENT else (
                f"{hop.qualified} calls {e.callee.qualified} before the next step; {why}. {evidence}".strip()
            )
            identity_only = (e.callee.name.lower().startswith(("resolve", "current"))
                             and ".getAuthentication()" in e.callee.body
                             and not re.search(r"\b(?:hasRole|hasAuthority|isMemberOf)\s*\(", e.callee.body))
            guards.append(GuardResult(name=e.callee.qualified,
                                      kind=K.AUTHENTICATION if identity_only else K.AUTHORIZATION,
                                      status=status, location=_loc(hop, e.line), reason=reason))
        elif why and e.line > next_line:
            guards.append(GuardResult(name=e.callee.qualified, kind=K.AUTHORIZATION, status=GuardStatus.INSUFFICIENT,
                                      location=_loc(hop, e.line),
                                      reason=f"{hop.qualified} calls {e.callee.qualified} only after line {next_line}, "
                                             f"so the check runs after the protected step."))
        elif e.line <= next_line and re.match(r"^(validate|verify|check|require|ensure)", e.callee.name, re.I) \
                and _ANY_THROW.search(e.callee.body):
            guards.append(GuardResult(name=e.callee.qualified, kind=K.VALIDATOR, status=GuardStatus.PRESENT,
                                      location=_loc(hop, e.line),
                                      reason=f"{e.callee.qualified} rejects bad input with "
                                             f"{_ANY_THROW.search(e.callee.body).group(1)}."))
    gap_limit = gap_limit or next_line
    for (line, name), gap in sorted(unresolved.items()):
        if line > gap_limit or (is_target and line >= gap_limit):
            continue
        gaps.append(str(gap))
        kind = K.AUTHORIZATION if _CHECK_NAME.match(name) else K.ENCODER if _ENCODER_NAME.match(name) else None
        if kind:
            guards.append(GuardResult(name=f"{gap.symbol}.{name}", kind=kind, status=GuardStatus.UNKNOWN,
                                      location=_loc(hop, line),
                                      reason=f"{hop.qualified} calls {name}() on {gap.symbol}, which is not in the "
                                             f"snapshot; whether it protects this step cannot be checked."))
    for c in hop.calls:
        if c.line > next_line or (c.line, c.name) in unresolved:
            continue
        if _ENCODER_NAME.match(c.name):
            guards.append(GuardResult(name=f"{c.qualifier or hop.class_name}.{c.name}", kind=K.ENCODER,
                                      status=GuardStatus.PRESENT, location=_loc(hop, c.line),
                                      reason=f"{hop.qualified} encodes the value with {c.name}() at line {c.line}."))
    lines = _body_lines(hop, next_line)
    canon = next(((n, t) for n, t in lines if any(f".{c}(" in t for c in _CANON_NAME)), None)
    if canon:
        contained = next(((n, t) for n, t in lines if n >= canon[0] and ".startsWith(" in t), None)
        guards.append(GuardResult(
            name=f"{hop.qualified} path check", kind=K.CANONICALIZER,
            status=GuardStatus.PRESENT if contained else GuardStatus.INSUFFICIENT, location=_loc(hop, canon[0]),
            reason=(f"The path is normalised (line {canon[0]}) and checked to stay inside the base folder "
                    f"(line {contained[0]})." if contained else
                    f"The path is normalised at line {canon[0]} but never checked to stay inside a base folder.")))
    # A helper whose output is handed to the next step (resolver, mapper) protects that step when the
    # helper itself normalises the path and checks containment (HIST-003 shape: "its only caller passes
    # the resolver's output").
    if not canon:
        for e in ix.callees.get(mkey(hop), []):
            if next_hop is not None and mkey(e.callee) == mkey(next_hop):
                continue  # the next step itself is checked as its own hop
            if e.line <= next_line and feeds_next(hop, e.line, next_line):
                why = canon_contained(ix, e.callee)
                if why:
                    guards.append(GuardResult(name=f"{e.callee.qualified} path check", kind=K.CANONICALIZER,
                                              status=GuardStatus.PRESENT, location=_loc(hop, e.line),
                                              reason=f"{hop.qualified} passes on the output of {e.callee.qualified}, "
                                                     f"which {why}."))
                    break
    consts = {f.name: f for f in ix.type_of(hop).fields if f.initializer and _CONST_COLLECTION.search(f.initializer)}
    for e in ix.callees.get(mkey(hop), []):
        if e.line <= next_line and allowlist_in(ix, e.callee):
            guards.append(GuardResult(name=e.callee.qualified, kind=K.ALLOWLIST, status=GuardStatus.PRESENT,
                                      location=_loc(hop, e.line),
                                      reason=f"{hop.qualified} passes the value through {e.callee.qualified}, which "
                                             f"{allowlist_in(ix, e.callee)}."))
    for n, t in lines:
        for m in _LOOKUP.finditer(t):
            if m.group(1) in consts:
                guards.append(GuardResult(name=f"{hop.class_name}.{m.group(1)}", kind=K.ALLOWLIST,
                                          status=GuardStatus.PRESENT, location=_loc(hop, n),
                                          reason=f"The value is looked up in the fixed list {m.group(1)} "
                                                 f"(declared at line {consts[m.group(1)].line}) before use."))
                break
    return guards, gaps


def feeds_next(hop: MethodDecl, call_line: int, next_line: int) -> bool:
    """The value produced on `call_line` is what `hop` hands on at `next_line`."""
    if call_line == next_line:
        return True
    text = dict(_body_lines(hop, next_line))
    a = re.match(r"\s*(?:final\s+)?(?:[\w<>\[\],.?\s]+\s+)?(\w+)\s*=[^=]", text.get(call_line, ""))
    return bool(a) and re.search(rf"\b{re.escape(a.group(1))}\b", text.get(next_line, "")) is not None


def canon_contained(ix: CodeIndex, m: MethodDecl, depth: int = 1) -> Optional[str]:
    """If `m` (or a method it calls) normalises a path and then checks it stays inside a base folder."""
    lines = _body_lines(m, m.end_line)
    canon = next((n for n, t in lines if any(f".{c}(" in t for c in _CANON_NAME)), None)
    if canon and next((n for n, t in lines if n >= canon and ".startsWith(" in t), None):
        return f"normalises the path (line {canon}) and checks it stays inside the base folder"
    if depth > 0:
        for e in ix.callees.get(mkey(m), []):
            why = canon_contained(ix, e.callee, depth - 1)
            if why:
                return f"calls {e.callee.qualified}, which {why}"
    return None


def allowlist_in(ix: CodeIndex, m: MethodDecl) -> Optional[str]:
    """If `m` maps its input through a fixed collection, describe it (else None)."""
    consts = {f.name: f for f in ix.type_of(m).fields if f.initializer and _CONST_COLLECTION.search(f.initializer)}
    for k, t in enumerate(m.body.splitlines()):
        for hit in _LOOKUP.finditer(t):
            if hit.group(1) in consts:
                return f"looks the value up in the fixed list {m.class_name}.{hit.group(1)} (line {m.start_line + k})"
    return None


def annotation_guards(ix: CodeIndex, hop: MethodDecl, cwe: Optional[str]) -> list[GuardResult]:
    out = []
    owner = ix.type_of(hop)
    for a in [*hop.annotations, *owner.annotations]:
        if a.name not in ("PreAuthorize", "Secured", "RolesAllowed", "PostAuthorize"):
            continue
        args = a.args.replace(" ", "")
        if "permitAll" in args:
            status, kind, why = GuardStatus.ABSENT, K.AUTHORIZATION, "allows everyone"
        elif "isAuthenticated" in args or "isFullyAuthenticated" in args:
            status, kind, why = GuardStatus.PRESENT, K.AUTHENTICATION, "requires a signed-in user only"
        elif str(cwe) == "639" and "#" not in args and "@" not in args:
            status, kind, why = GuardStatus.INSUFFICIENT, K.AUTHORIZATION, ("checks a role, not whether the caller "
                                                                            "owns the requested object")
        else:
            status, kind, why = GuardStatus.PRESENT, K.AUTHORIZATION, f"requires {a.args.strip() or 'a role'}"
        where = hop.file if a in hop.annotations else ix.type_file.get(owner.name, hop.file)
        out.append(GuardResult(name=f"@{a.name}({a.args.strip()})", kind=kind, status=status,
                               location=CodeLocation(file_path=where, start_line=a.line, symbol=hop.qualified),
                               reason=f"@{a.name} on {hop.qualified if a in hop.annotations else owner.name} {why}."))
    return out


# ---------------------------------------------------------------------- HTTP security chains and filters


@dataclass
class Matcher:
    http_method: Optional[str]
    patterns: Optional[list[str]]  # None = anyRequest()
    action: str
    arg: str
    line: int
    when: Optional[tuple[str, str]] = None  # (flag expression, property behind it) when inside an if-block


@dataclass
class Chain:
    method: MethodDecl
    scope: Optional[list[str]]  # securityMatcher patterns, None = every request
    matchers: list[Matcher]
    condition: Optional[tuple[str, str, str]] = None  # (kind, name, wanted value)
    condition_line: int = 0


@dataclass
class FilterReg:
    filter_type: TypeDecl
    patterns: Optional[list[str]]  # None = every request
    file: str
    line: int


@dataclass
class RouteFacts:
    guards: list[GuardResult] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    permit_all: Optional[CodeLocation] = None
    conditional: Optional[str] = None


_RULE = re.compile(r"\b(requestMatchers|anyRequest)\s*\(([^)]*)\)\s*\.\s*(\w+)\s*\(([^)]*)\)")


def _quoted(text: str) -> list[str]:
    return re.findall(r'"([^"]*)"', text)


def _condition(t: TypeDecl, m: MethodDecl) -> tuple[Optional[tuple[str, str, str]], int]:
    for a in [*m.annotations, *t.annotations]:
        if a.name == "ConditionalOnProperty":
            name = re.search(r'(?:name|value)\s*=\s*"([^"]+)"', a.args) or re.search(r'"([^"]+)"', a.args)
            want = re.search(r'havingValue\s*=\s*"([^"]*)"', a.args)
            return ("property", name.group(1) if name else "?", want.group(1) if want else "true"), a.line
        if a.name == "Profile":
            return ("profile", "spring.profiles.active", (_quoted(a.args) or ["?"])[0]), a.line
    return None, 0


def security_chains(ix: CodeIndex) -> list[Chain]:
    out = []
    for t in (t for fi in ix.files.values() for t in fi.types):
        for m in t.methods:
            if "HttpSecurity" not in m.body or "SecurityFilterChain" not in m.body:
                continue
            ln = lambda pos: m.start_line + m.body.count("\n", 0, pos)  # noqa: E731
            scope = re.search(r"\bsecurityMatcher\s*\(([^)]*)\)", m.body)
            matchers = []
            for r in _RULE.finditer(m.body):
                args = r.group(2)
                verb = re.search(r"HttpMethod\.(\w+)", args)
                matchers.append(Matcher(verb.group(1) if verb else None,
                                        None if r.group(1) == "anyRequest" else _quoted(args), r.group(3),
                                        r.group(4), ln(r.start())))
            flags = {f.name: (_quoted(a.args) or ["?"])[0].strip("${}").split(":")[0]
                      for f in t.fields for a in f.annotations if a.name == "Value"}
            for blk in re.finditer(r"\bif\s*\(\s*(!?)\s*(\w+)\s*\)\s*\{", m.body):
                end, depth = blk.end(), 1
                while depth and end < len(m.body):
                    depth += {"{": 1, "}": -1}.get(m.body[end], 0)
                    end += 1
                for mt in matchers:
                    if blk.end() <= _offset(m.body, mt.line - m.start_line) < end:
                        mt.when = (blk.group(1) + blk.group(2), flags.get(blk.group(2), blk.group(2)))
            cond, cline = _condition(t, m)
            out.append(Chain(m, _quoted(scope.group(1)) if scope else None, matchers, cond, cline))
    return out


def _offset(text: str, line_index: int) -> int:
    pos = 0
    for _ in range(line_index):
        pos = text.index("\n", pos) + 1
    return pos


def filter_registrations(ix: CodeIndex) -> list[FilterReg]:
    out, registered = [], set()
    for m in ix.methods():
        if "addUrlPatterns" not in m.body:
            continue
        pats = [p for a in re.findall(r"addUrlPatterns\s*\(([^)]*)\)", m.body) for p in _quoted(a)]
        for typ, line in m.news:
            t = next((x for fi in ix.files.values() for x in fi.types if x.name == typ.split("<")[0]), None)
            if t and t.name.endswith("Filter"):
                out.append(FilterReg(t, pats, m.file, line))
                registered.add(t.name)
    for fi in ix.files.values():
        for t in fi.types:
            if t.name not in registered and any(a.name == "Component" for a in t.annotations) and \
                    set(t.extends) & {"OncePerRequestFilter", "GenericFilterBean", "Filter"} | \
                    set(t.implements) & {"Filter"}:
                out.append(FilterReg(t, None, fi.path, t.start_line))
    return out


def ant_match(pattern: str, path: str, servlet: bool = False) -> bool:
    """Spring-style matcher: ** = any depth, * = one segment. Servlet URL patterns: '/x/*' = prefix."""
    if servlet and pattern.endswith("/*"):
        pattern = pattern[:-1] + "**"
    rx = ""
    for part in re.split(r"(\*\*|\*|\{[^}]+\})", pattern):
        rx += {"**": ".*", "*": "[^/]*"}.get(part, "[^/]+" if part.startswith("{") else re.escape(part))
    rx = rx.replace("/.*", "(?:/.*)?")
    path = re.sub(r"\{[^}]+\}", "x", path)
    return re.fullmatch(rx, path) is not None


def _chain_active(c: Chain, artifacts, profile: Optional[str]) -> Optional[bool]:
    if c.condition is None:
        return True
    kind, name, want = c.condition
    if kind == "profile":
        return None if not profile else profile == want
    if artifacts is None or not profile:
        return None
    got = artifacts.config_value(name, profile)
    return None if got is None else got[0] == want


def _flag_on(mt: Matcher, artifacts, profile: Optional[str]) -> Optional[bool]:
    if mt.when is None:
        return True
    expr, prop = mt.when
    got = artifacts.config_value(prop, profile or "default") if artifacts else None
    if got is None:
        return None
    on = got[0].strip().lower() == "true"
    return not on if expr.startswith("!") else on


def _matcher_for(c: Chain, verb: Optional[str], path: str, artifacts=None, profile: Optional[str] = None,
                 unsure: Optional[list] = None) -> Optional[Matcher]:
    for mt in c.matchers:
        if mt.http_method and verb and mt.http_method != verb:
            continue
        if mt.patterns is None or any(ant_match(p, path) for p in mt.patterns):
            on = _flag_on(mt, artifacts, profile)
            if on is None and unsure is not None:
                unsure.append(mt)
                continue
            if on is False:
                continue
            return mt
    return None


def _matcher_guard(c: Chain, mt: Matcher, cwe: Optional[str], route: str) -> tuple[Optional[GuardResult], str]:
    loc = CodeLocation(file_path=c.method.file, start_line=mt.line, symbol=c.method.qualified)
    rule = f"{'anyRequest()' if mt.patterns is None else 'requestMatchers(' + ', '.join(mt.patterns) + ')'}" \
           f".{mt.action}({mt.arg})"
    where = f"{c.method.qualified} line {mt.line}: {rule}"
    a = mt.action
    if a == "denyAll":
        return GuardResult(name=rule, kind=K.CONFIGURATION, status=GuardStatus.PRESENT, location=loc,
                           reason=f"{where} blocks {route} for everyone."), "deny"
    if a == "permitAll":
        return GuardResult(name=rule, kind=K.CONFIGURATION, status=GuardStatus.ABSENT, location=loc,
                           reason=f"{where} lets anyone call {route}, signed in or not."), "permit"
    if a in ("authenticated", "fullyAuthenticated"):
        authz = str(cwe) in AUTHZ_CWES or cwe is None
        return GuardResult(name=rule, kind=K.AUTHENTICATION,
                           status=GuardStatus.INSUFFICIENT if authz else GuardStatus.PRESENT, location=loc,
                           reason=f"{where} requires a signed-in user" +
                                  ("; any signed-in user passes, so it does not limit who may do this." if authz
                                   else ".")), "auth"
    if a.startswith("has"):
        weak = str(cwe) == "639"
        return GuardResult(name=rule, kind=K.AUTHORIZATION, status=GuardStatus.INSUFFICIENT if weak
                           else GuardStatus.PRESENT, location=loc,
                           reason=f"{where} requires {mt.arg or a} for {route}" +
                                  ("; a role check does not stop access to another user's object." if weak
                                   else ".")), "role"
    return GuardResult(name=rule, kind=K.AUTHORIZATION, status=GuardStatus.UNKNOWN, location=loc,
                       reason=f"{where} uses a custom rule whose outcome cannot be read from the code."), "conditional"


def route_guards(ix: CodeIndex, entry: EntryPoint, cwe: Optional[str], artifacts=None,
                 profile: Optional[str] = None) -> RouteFacts:
    facts = RouteFacts()
    if not entry.route:
        return facts
    route = f"{entry.http_method or ''} {entry.route}".strip()
    candidates = [c for c in security_chains(ix) if c.scope is None or any(ant_match(p, entry.route) for p in c.scope)]
    active = [(c, _chain_active(c, artifacts, profile)) for c in candidates]
    live = [c for c, on in active if on]
    unsure = [c for c, on in active if on is None]
    if unsure:
        outcomes = {(_matcher_for(c, entry.http_method, entry.route) or Matcher(None, None, "none", "", 0)).action
                    for c in [*live, *unsure]}
        names = sorted({f"{c.condition[1]}" for c in unsure})
        if len(outcomes) > 1:
            facts.conditional = (f"Which security chain protects {route} depends on {', '.join(names)}, "
                                 f"which is not known for profile {profile or '(unknown)'}.")
            facts.gaps.append(facts.conditional)
            for c in unsure:
                mt = _matcher_for(c, entry.http_method, entry.route)
                if mt:
                    g, _ = _matcher_guard(c, mt, cwe, route)
                    facts.guards.append(g.model_copy(update={
                        "status": GuardStatus.UNKNOWN,
                        "reason": f"Only applies when {c.condition[1]} = {c.condition[2]} "
                                  f"(line {c.condition_line}): {g.reason}"}))
            return facts
        live = live or unsure
    for c in live[:1]:  # Spring uses the first matching chain
        maybe: list[Matcher] = []
        mt = _matcher_for(c, entry.http_method, entry.route, artifacts, profile, maybe)
        if maybe:
            alt = maybe[0]
            g_alt, _ = _matcher_guard(c, alt, cwe, route)
            facts.conditional = (f"Whether {alt.action}() applies to {route} (line {alt.line}) depends on "
                                 f"{alt.when[1]}, which has no value for profile {profile or '(unknown)'}.")
            facts.gaps.append(facts.conditional)
            facts.guards.append(g_alt.model_copy(update={"status": GuardStatus.UNKNOWN, "reason": facts.conditional}))
        if not mt:
            continue
        g, outcome = _matcher_guard(c, mt, cwe, route)
        facts.guards.append(g)
        if outcome == "permit":
            facts.permit_all = g.location
        if outcome == "conditional":
            facts.conditional = g.reason
    for reg in filter_registrations(ix):
        if reg.patterns is not None and not any(ant_match(p, entry.route, servlet=True) for p in reg.patterns):
            continue
        do = next((m for m in reg.filter_type.methods if m.name in ("doFilter", "doFilterInternal")), None)
        why = denies_access(ix, do) if do else None
        if why:
            authz = str(cwe) in AUTHZ_CWES or cwe is None
            facts.guards.append(GuardResult(
                name=reg.filter_type.name, kind=K.AUTHENTICATION,
                status=GuardStatus.INSUFFICIENT if authz else GuardStatus.PRESENT,
                location=CodeLocation(file_path=reg.file, start_line=reg.line, symbol=reg.filter_type.name),
                reason=f"Filter {reg.filter_type.name} runs for {route} "
                       f"({', '.join(reg.patterns) if reg.patterns else 'every request'}); {why}" +
                       ("; it checks who is calling, not what they may do." if authz else ".")))
    return facts


def path_status_kinds(guards: list[GuardResult], cwe: Optional[str]) -> list[GuardResult]:
    """Guards that, on their own, protect the route against this weakness."""
    want = relevant_kinds(cwe)
    return [g for g in guards if g.status is GuardStatus.PRESENT and g.kind in want]

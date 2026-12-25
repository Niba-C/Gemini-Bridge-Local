"""Linear-time pure-Python JS / TS / JSX / TSX static lexer and structural checker.

Zero external dependencies, zero code execution, zero regex backtracking.
Detects lexical/delimiter/JSX errors and extracts static module specifiers.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from .local_inspection import Boundary

JsTsDialect = Literal["javascript", "typescript", "jsx", "tsx"]

_IDENT_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$")
_IDENT_CONT = _IDENT_START | frozenset("0123456789")
_REGEX_FLAGS = frozenset("dgimsuvy")
_KEYWORDS_ALLOW_REGEX = frozenset({
    "return", "throw", "case", "delete", "void", "typeof", "yield", "await",
    "in", "instanceof", "new", "of", "else", "do", "export", "default",
})
# Note: '>' / '>>' / '>>>' are intentionally excluded so TS generics ending in `>;`
# (e.g. `type Ids = Array<string>;`, `Array<Array<number>>;`) are never false-positives.
_BINARY_OPS = frozenset({
    "+", "-", "*", "/", "%", "**", "=", "+=", "-=", "*=", "/=", "%=",
    "==", "===", "!=", "!==", "<", "<=", ">=", "&&", "||", "??",
    "&", "|", "^", "<<",
})
_CONTINUATION_PUNCT = _BINARY_OPS | frozenset({",", ".", "?.", ":", "=>", "?", "...", "(" , "["})
_VALUE_END_KINDS = frozenset({"ident", "number", "string", "regex", "template_end"})
_VALUE_END_PUNCT = frozenset({")", "]", "++", "--"})
_VOID_JSX_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link",
    "meta", "param", "source", "track", "wbr",
})
_COND_KEYWORDS = frozenset({"if", "while", "for", "with"})


@dataclass
class _Tok:
    kind: str  # ident, number, string, regex, template_end, punct, jsx_open, jsx_close, jsx_self
    value: str
    line: int
    col: int


@dataclass
class JsTsCheckResult:
    ok: bool
    error: dict[str, Any] | None = None
    imports: list[dict[str, Any]] = field(default_factory=list)
    uses_commonjs: bool = False
    uses_esm: bool = False


class _JsTsSyntaxError(Exception):
    def __init__(self, reason: str, line: int, col: int):
        self.reason = reason
        self.line = line
        self.col = col


def _allows_regex_after(
    prev: _Tok | None,
    prev_prev: _Tok | None,
    *,
    last_paren_was_cond: bool,
) -> bool:
    if prev is None:
        return True
    if prev.kind == "ident":
        # Property access like `stats.default / stats.total` is division, not regex.
        if prev_prev is not None and prev_prev.kind == "punct" and prev_prev.value in (".", "?."):
            return False
        return prev.value in _KEYWORDS_ALLOW_REGEX
    if prev.kind in _VALUE_END_KINDS:
        return False
    if prev.kind == "punct":
        if prev.value == ")":
            return last_paren_was_cond
        if prev.value in _VALUE_END_PUNCT:
            return False
        return True
    return True


def _allows_jsx_after(prev: _Tok | None) -> bool:
    if prev is None:
        return True
    if prev.kind == "ident":
        return prev.value in {"return", "yield", "await", "case", "default", "export", "else", "do", "in", "of", "typeof"}
    if prev.kind == "punct":
        return prev.value in {"(", "[", "{", ",", ":", "?", "=", "=>", "&&", "||", "??", "!", ";", "}", "...", ">"}
    if prev.kind in {"jsx_open", "jsx_close", "jsx_self"}:
        return True
    return False


class _Lexer:
    def __init__(self, source: str, *, dialect: JsTsDialect, max_depth: int, max_tokens: int):
        self.s = source
        self.n = len(source)
        self.dialect = dialect
        self.is_jsx = dialect in ("jsx", "tsx")
        self.is_ts = dialect in ("typescript", "tsx")
        self.max_depth = max_depth
        self.max_tokens = max_tokens
        self.i = 0
        self.line = 1
        self.col = 1
        self.tokens: list[_Tok] = []
        self.stack: list[tuple[str, int, int, bool]] = []  # (kind, line, col, is_cond_paren)
        self.last_paren_was_cond = False
        self.jsx_stack: list[tuple[str, int, int]] = []
        self.jsx_brace_depth: list[int] = []

    def _emit(self, kind: str, value: str, line: int, col: int) -> _Tok:
        if len(self.tokens) >= self.max_tokens:
            raise Boundary("complexity_budget")
        tok = _Tok(kind, value, line, col)
        self.tokens.append(tok)
        return tok

    def _advance(self, count: int = 1) -> None:
        for _ in range(count):
            if self.i < self.n:
                ch = self.s[self.i]
                self.i += 1
                if ch == "\n":
                    self.line += 1
                    self.col = 1
                else:
                    self.col += 1

    def _skip_ws_and_comments(self) -> None:
        s, n = self.s, self.n
        while self.i < n:
            ch = s[self.i]
            if ch in " \t\r\n\f\v":
                self._advance()
                continue
            if ch == "/" and self.i + 1 < n:
                nxt = s[self.i + 1]
                if nxt == "/":
                    self._advance(2)
                    while self.i < n and s[self.i] != "\n":
                        self._advance()
                    continue
                if nxt == "*":
                    start_line, start_col = self.line, self.col
                    self._advance(2)
                    closed = False
                    while self.i + 1 < n:
                        if s[self.i] == "*" and s[self.i + 1] == "/":
                            self._advance(2)
                            closed = True
                            break
                        self._advance()
                    if not closed:
                        raise _JsTsSyntaxError("unterminated_comment", start_line, start_col)
                    continue
            break

    def _scan_string(self, quote: str) -> str:
        start_line, start_col = self.line, self.col
        self._advance()
        out: list[str] = []
        s, n = self.s, self.n
        while self.i < n:
            ch = s[self.i]
            if ch == "\\":
                self._advance()
                if self.i >= n:
                    raise _JsTsSyntaxError("unterminated_string", start_line, start_col)
                out.append(s[self.i])
                self._advance()
                continue
            if ch == "\n" or ch == "\r":
                raise _JsTsSyntaxError("unterminated_string", start_line, start_col)
            if ch == quote:
                self._advance()
                return "".join(out)
            out.append(ch)
            self._advance()
        raise _JsTsSyntaxError("unterminated_string", start_line, start_col)

    def _scan_template(self, *, consume_open: bool = True) -> None:
        start_line, start_col = self.line, self.col
        if consume_open:
            self._advance()  # consume `
        s, n = self.s, self.n
        while self.i < n:
            ch = s[self.i]
            if ch == "\\":
                self._advance(2)
                continue
            if ch == "`":
                self._advance()
                self._emit("template_end", "", start_line, start_col)
                return
            if ch == "$" and self.i + 1 < n and s[self.i + 1] == "{":
                self._advance(2)
                if len(self.stack) >= self.max_depth:
                    raise Boundary("complexity_budget")
                self.stack.append(("${", self.line, self.col, False))
                self._emit("punct", "${", self.line, self.col)
                return
            self._advance()
        raise _JsTsSyntaxError("unterminated_template", start_line, start_col)

    def _skip_inline_template(self) -> None:
        """Skip a template literal (including nested `${...}`) inside a JSX attribute."""
        start_line, start_col = self.line, self.col
        self._advance()  # consume `
        s, n = self.s, self.n
        brace_depth = 0
        while self.i < n:
            ch = s[self.i]
            if ch == "\\":
                self._advance(2)
                continue
            if brace_depth == 0:
                if ch == "`":
                    self._advance()
                    return
                if ch == "$" and self.i + 1 < n and s[self.i + 1] == "{":
                    self._advance(2)
                    brace_depth = 1
                    continue
            else:
                if ch in "\"'":
                    self._scan_string(ch)
                    continue
                if ch == "`":
                    self._skip_inline_template()
                    continue
                if ch == "{":
                    brace_depth += 1
                elif ch == "}":
                    brace_depth -= 1
            self._advance()
        raise _JsTsSyntaxError("unterminated_template", start_line, start_col)

    def _scan_regex(self) -> None:
        start_line, start_col = self.line, self.col
        self._advance()  # consume /
        in_class = False
        s, n = self.s, self.n
        while self.i < n:
            ch = s[self.i]
            if ch == "\\":
                self._advance()
                if self.i >= n or s[self.i] == "\n":
                    raise _JsTsSyntaxError("unterminated_regex", start_line, start_col)
                self._advance()
                continue
            if ch == "\n" or ch == "\r":
                raise _JsTsSyntaxError("unterminated_regex", start_line, start_col)
            if ch == "[":
                in_class = True
            elif ch == "]":
                in_class = False
            elif ch == "/" and not in_class:
                self._advance()
                seen_flags: set[str] = set()
                while self.i < n and s[self.i] in _IDENT_CONT:
                    fl = s[self.i]
                    if fl not in _REGEX_FLAGS or fl in seen_flags:
                        raise _JsTsSyntaxError("invalid_regex_flags", self.line, self.col)
                    seen_flags.add(fl)
                    self._advance()
                self._emit("regex", "", start_line, start_col)
                return
            self._advance()
        raise _JsTsSyntaxError("unterminated_regex", start_line, start_col)

    def _scan_number(self) -> str:
        start_line, start_col = self.line, self.col
        start = self.i
        s, n = self.s, self.n
        if s[self.i] == "0" and self.i + 1 < n and s[self.i + 1] in "xXoObB":
            base_ch = s[self.i + 1].lower()
            self._advance(2)
            allowed = {
                "x": "0123456789abcdefABCDEF_",
                "o": "01234567_",
                "b": "01_",
            }[base_ch]
            digits = 0
            while self.i < n and s[self.i] in allowed:
                if s[self.i] != "_":
                    digits += 1
                self._advance()
            if digits == 0:
                raise _JsTsSyntaxError("invalid_number", start_line, start_col)
            if self.i < n and s[self.i] == "n":
                self._advance()
            elif self.i < n and s[self.i] in _IDENT_START:
                raise _JsTsSyntaxError("invalid_number", start_line, start_col)
            return s[start : self.i]
        seen_dot = False
        seen_exp = False
        while self.i < n:
            ch = s[self.i]
            if ch.isdigit() or ch == "_":
                self._advance()
                continue
            if ch == "." and not seen_dot and not seen_exp:
                seen_dot = True
                self._advance()
                continue
            if ch in "eE" and not seen_exp:
                seen_exp = True
                self._advance()
                if self.i < n and s[self.i] in "+-":
                    self._advance()
                if self.i >= n or not s[self.i].isdigit():
                    raise _JsTsSyntaxError("invalid_number", start_line, start_col)
                continue
            break
        if self.i < n and s[self.i] == "n" and not seen_dot and not seen_exp:
            self._advance()
        elif self.i < n and s[self.i] in _IDENT_START:
            raise _JsTsSyntaxError("invalid_number", start_line, start_col)
        return s[start : self.i]

    def _try_skip_ts_type_args(self) -> bool:
        """Skip balanced `<...>` type arguments immediately after a TSX component tag name."""
        s, n = self.s, self.n
        if not self.is_ts or self.i >= n or s[self.i] != "<":
            return False
        save_i, save_line, save_col = self.i, self.line, self.col
        depth = 0
        while self.i < n:
            ch = s[self.i]
            if ch == "<":
                depth += 1
                if depth > self.max_depth:
                    raise Boundary("complexity_budget")
                self._advance()
                continue
            if ch == ">":
                # Don't confuse `=>` arrow inside type arg with closing `>`
                if self.i > 0 and s[self.i - 1] == "=":
                    self._advance()
                    continue
                depth -= 1
                self._advance()
                if depth == 0:
                    return True
                continue
            if ch in "\"'":
                self._scan_string(ch)
                continue
            if ch == ";":
                self.i, self.line, self.col = save_i, save_line, save_col
                return False
            self._advance()
        self.i, self.line, self.col = save_i, save_line, save_col
        return False

    def _try_scan_jsx_tag(self) -> bool:
        """Attempt to scan a JSX opening/closing/self-closing/fragment tag at '<'."""
        s, n = self.s, self.n
        save_i, save_line, save_col = self.i, self.line, self.col
        start_line, start_col = self.line, self.col
        self._advance()  # consume '<'
        if self.i >= n:
            self.i, self.line, self.col = save_i, save_line, save_col
            return False
        # Closing tag </Name> or </>
        if s[self.i] == "/":
            self._advance()
            name_start = self.i
            while self.i < n and (s[self.i] in _IDENT_CONT or s[self.i] in ".-:"):
                self._advance()
            name = s[name_start : self.i]
            while self.i < n and s[self.i] in " \t\r\n":
                self._advance()
            if self.i >= n or s[self.i] != ">":
                self.i, self.line, self.col = save_i, save_line, save_col
                return False
            self._advance()  # consume '>'
            if not self.jsx_stack:
                raise _JsTsSyntaxError("jsx_tag_mismatch", start_line, start_col)
            open_name, _, _ = self.jsx_stack.pop()
            if self.jsx_brace_depth:
                self.jsx_brace_depth.pop()
            if open_name != name:
                raise _JsTsSyntaxError("jsx_tag_mismatch", start_line, start_col)
            self._emit("jsx_close", name, start_line, start_col)
            return True
        # Fragment <>
        if s[self.i] == ">":
            self._advance()
            if len(self.jsx_stack) >= self.max_depth:
                raise Boundary("complexity_budget")
            self.jsx_stack.append(("", start_line, start_col))
            self.jsx_brace_depth.append(len(self.stack))
            self._emit("jsx_open", "", start_line, start_col)
            return True
        # Opening tag must start with identifier
        if s[self.i] not in _IDENT_START:
            self.i, self.line, self.col = save_i, save_line, save_col
            return False
        name_start = self.i
        while self.i < n and (s[self.i] in _IDENT_CONT or s[self.i] in ".-:"):
            self._advance()
        name = s[name_start : self.i]
        # Disambiguate TS generic arrow/parameter list like <T,>(x: T)
        if self.i < n and s[self.i] == ",":
            self.i, self.line, self.col = save_i, save_line, save_col
            return False
        # Support TSX generic component `<Select<string> value="a">`
        if self.is_ts and self.i < n and s[self.i] == "<":
            if not self._try_skip_ts_type_args():
                self.i, self.line, self.col = save_i, save_line, save_col
                return False
        # Scan attributes until '>' or '/>'
        attr_depth = 0
        while self.i < n:
            ch = s[self.i]
            if ch == "/" and self.i + 1 < n and s[self.i + 1] == "/":
                self._advance(2)
                while self.i < n and s[self.i] != "\n":
                    self._advance()
                continue
            if ch == "/" and self.i + 1 < n and s[self.i + 1] == "*":
                c_line, c_col = self.line, self.col
                self._advance(2)
                closed = False
                while self.i + 1 < n:
                    if s[self.i] == "*" and s[self.i + 1] == "/":
                        self._advance(2)
                        closed = True
                        break
                    self._advance()
                if not closed:
                    raise _JsTsSyntaxError("unterminated_comment", c_line, c_col)
                continue
            if ch in "\"'":
                self._scan_string(ch)
                continue
            if ch == "`" and attr_depth > 0:
                self._skip_inline_template()
                continue
            if ch == "{":
                self._advance()
                attr_depth += 1
                if attr_depth > self.max_depth:
                    raise Boundary("complexity_budget")
                continue
            if ch == "}":
                if attr_depth > 0:
                    attr_depth -= 1
                    self._advance()
                    continue
                self.i, self.line, self.col = save_i, save_line, save_col
                return False
            if attr_depth == 0:
                if ch == "/" and self.i + 1 < n and s[self.i + 1] == ">":
                    self._advance(2)
                    self._emit("jsx_self", name, start_line, start_col)
                    return True
                if ch == ">":
                    self._advance()
                    if name.lower() in _VOID_JSX_TAGS:
                        self._emit("jsx_self", name, start_line, start_col)
                    else:
                        if len(self.jsx_stack) >= self.max_depth:
                            raise Boundary("complexity_budget")
                        self.jsx_stack.append((name, start_line, start_col))
                        self.jsx_brace_depth.append(len(self.stack))
                        self._emit("jsx_open", name, start_line, start_col)
                    return True
                if ch == ";":
                    self.i, self.line, self.col = save_i, save_line, save_col
                    return False
                if ch == "<":
                    self.i, self.line, self.col = save_i, save_line, save_col
                    return False
                if ch == " " and s[self.i : self.i + 9] == " extends ":
                    self.i, self.line, self.col = save_i, save_line, save_col
                    return False
            self._advance()
        self.i, self.line, self.col = save_i, save_line, save_col
        return False

    def tokenize(self) -> list[_Tok]:
        s, n = self.s, self.n
        if s.startswith("#!"):
            while self.i < n and s[self.i] != "\n":
                self._advance()
        while True:
            if self.is_jsx and self.jsx_stack and len(self.stack) == self.jsx_brace_depth[-1]:
                while self.i < n and s[self.i] not in "<{}":
                    self._advance()
                if self.i >= n:
                    break
                ch = s[self.i]
                line, col = self.line, self.col
                if ch == "<":
                    if self._try_scan_jsx_tag():
                        continue
                    self._advance()
                    continue
                if ch == "{":
                    self._advance()
                    if len(self.stack) >= self.max_depth:
                        raise Boundary("complexity_budget")
                    self.stack.append(("{", line, col, False))
                    self._emit("punct", "{", line, col)
                    continue
                if ch == "}":
                    raise _JsTsSyntaxError("unmatched_delimiter", line, col)
            self._skip_ws_and_comments()
            if self.i >= n:
                break
            ch = s[self.i]
            line, col = self.line, self.col
            prev = self.tokens[-1] if self.tokens else None
            prev_prev = self.tokens[-2] if len(self.tokens) >= 2 else None
            if ch in "\"'":
                val = self._scan_string(ch)
                self._emit("string", val, line, col)
                continue
            if ch == "`":
                self._scan_template()
                continue
            if ch.isdigit() or (ch == "." and self.i + 1 < n and s[self.i + 1].isdigit()):
                val = self._scan_number()
                self._emit("number", val, line, col)
                continue
            if ch in _IDENT_START:
                start = self.i
                while self.i < n and s[self.i] in _IDENT_CONT:
                    self._advance()
                self._emit("ident", s[start : self.i], line, col)
                continue
            if ch == "/" and _allows_regex_after(prev, prev_prev, last_paren_was_cond=self.last_paren_was_cond):
                self._scan_regex()
                continue
            if self.is_jsx and ch == "<" and _allows_jsx_after(prev):
                if self._try_scan_jsx_tag():
                    continue
            if ch in "([{":
                is_cond = (
                    ch == "("
                    and prev is not None
                    and prev.kind == "ident"
                    and prev.value in _COND_KEYWORDS
                    and not (prev_prev is not None and prev_prev.kind == "punct" and prev_prev.value in (".", "?."))
                )
                self._advance()
                if len(self.stack) >= self.max_depth:
                    raise Boundary("complexity_budget")
                self.stack.append((ch, line, col, is_cond))
                self._emit("punct", ch, line, col)
                continue
            if ch in ")]}":
                self._advance()
                if not self.stack:
                    raise _JsTsSyntaxError("unmatched_delimiter", line, col)
                open_ch, _, _, is_cond = self.stack.pop()
                if ch == ")":
                    self.last_paren_was_cond = is_cond
                if ch == "}" and open_ch == "${":
                    self._emit("punct", "}", line, col)
                    self._scan_template(consume_open=False)
                    continue
                pairs = {"(": ")", "[": "]", "{": "}"}
                if pairs.get(open_ch) != ch:
                    raise _JsTsSyntaxError("unmatched_delimiter", line, col)
                self._emit("punct", ch, line, col)
                continue
            for length in (4, 3, 2):
                cand = s[self.i : self.i + length]
                if cand in {
                    ">>>=", "===", "!==", ">>>", "<<=", ">>=", "**=", "&&=", "||=", "??=", "...",
                    "==", "!=", "<=", ">=", "&&", "||", "??", "=>", "++", "--", "+=", "-=",
                    "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "**", "?.",
                }:
                    self._advance(length)
                    self._emit("punct", cand, line, col)
                    break
            else:
                self._advance()
                self._emit("punct", ch, line, col)

        if self.stack:
            _, open_line, open_col, _ = self.stack[-1]
            raise _JsTsSyntaxError("unclosed_delimiter", open_line, open_col)
        if self.jsx_stack:
            _, j_line, j_col = self.jsx_stack[-1]
            raise _JsTsSyntaxError("jsx_unclosed_tag", j_line, j_col)
        return self.tokens


def _check_structure_and_extract(tokens: list[_Tok], dialect: JsTsDialect) -> tuple[list[dict[str, Any]], bool, bool]:
    imports: list[dict[str, Any]] = []
    uses_cjs = False
    uses_esm = False
    n = len(tokens)
    delims: list[str] = []  # exact container stack: "(", "[", "{", "${"
    brace_depth = 0
    saw_if_at: dict[int, bool] = {}
    saw_try_at: dict[int, bool] = {}
    stmt_start = True

    def is_punct(idx: int, val: str) -> bool:
        return 0 <= idx < n and tokens[idx].kind == "punct" and tokens[idx].value == val

    def is_ident(idx: int, val: str) -> bool:
        return 0 <= idx < n and tokens[idx].kind == "ident" and tokens[idx].value == val

    def at_new_line(idx: int) -> bool:
        if idx == 0:
            return True
        prev = tokens[idx - 1]
        if prev.line == tokens[idx].line:
            return False
        if prev.kind == "punct" and prev.value in _CONTINUATION_PUNCT:
            return False
        return True

    def is_member_prop(idx: int) -> bool:
        return idx > 0 and tokens[idx - 1].kind == "punct" and tokens[idx - 1].value in (".", "?.")

    i = 0
    while i < n:
        t = tokens[i]
        in_paren = bool(delims) and delims[-1] == "("
        in_bracket = bool(delims) and delims[-1] == "["
        effective_stmt_start = stmt_start or (not in_paren and not in_bracket and at_new_line(i))

        if t.kind == "punct":
            if t.value in ("{", "${"):
                delims.append(t.value)
                brace_depth += 1
                stmt_start = True
                i += 1
                continue
            if t.value == "}":
                if delims and delims[-1] in ("{", "${"):
                    delims.pop()
                saw_if_at.pop(brace_depth, None)
                saw_try_at.pop(brace_depth, None)
                brace_depth = max(0, brace_depth - 1)
                stmt_start = False
                i += 1
                continue
            if t.value == "(":
                delims.append("(")
                stmt_start = False
                i += 1
                continue
            if t.value == ")":
                if delims and delims[-1] == "(":
                    delims.pop()
                stmt_start = False
                i += 1
                continue
            if t.value == "[":
                delims.append("[")
                stmt_start = False
                i += 1
                continue
            if t.value == "]":
                if delims and delims[-1] == "[":
                    delims.pop()
                stmt_start = False
                i += 1
                continue
            if t.value == ";":
                stmt_start = True
                i += 1
                continue
            # Double comma only rejected directly inside parens (array holes like foo([1, , 3]) are valid)
            if t.value == "," and in_paren and i + 1 < n and is_punct(i + 1, ","):
                raise _JsTsSyntaxError("invalid_syntax", tokens[i + 1].line, tokens[i + 1].col)
            # Missing operand before ';' (e.g. const x = ; or const x = 1 + ;)
            if t.value in _BINARY_OPS and i + 1 < n and is_punct(i + 1, ";"):
                raise _JsTsSyntaxError("invalid_syntax", tokens[i + 1].line, tokens[i + 1].col)

        if t.kind == "ident":
            # CommonJS detection
            if t.value == "module" and i + 2 < n and is_punct(i + 1, ".") and is_ident(i + 2, "exports"):
                uses_cjs = True
            elif t.value == "exports" and i + 1 < n and is_punct(i + 1, "."):
                uses_cjs = True
            elif t.value == "require" and i + 2 < n and is_punct(i + 1, "(") and tokens[i + 2].kind == "string":
                if not is_member_prop(i):
                    uses_cjs = True
                    if is_punct(i + 3, ")"):
                        imports.append({"specifier": tokens[i + 2].value, "kind": "require", "line": t.line})

            # Dynamic import("...")
            elif t.value == "import" and i + 2 < n and is_punct(i + 1, "("):
                if tokens[i + 2].kind == "string" and is_punct(i + 3, ")"):
                    imports.append({"specifier": tokens[i + 2].value, "kind": "dynamic_import", "line": t.line})

            # Static import statement
            elif t.value == "import" and (effective_stmt_start or (i > 0 and is_punct(i - 1, "}"))) and not is_member_prop(i):
                if i + 1 < n and tokens[i + 1].kind == "string":
                    uses_esm = True
                    imports.append({"specifier": tokens[i + 1].value, "kind": "import", "line": t.line})
                elif i + 1 < n and is_punct(i + 1, "("):
                    pass
                else:
                    uses_esm = True
                    j = i + 1
                    brace_in_imp = 0
                    found_from = False
                    while j < n and not is_punct(j, ";"):
                        if is_punct(j, "{"):
                            brace_in_imp += 1
                        elif is_punct(j, "}"):
                            brace_in_imp = max(0, brace_in_imp - 1)
                        elif brace_in_imp > 0 and is_punct(j, ",") and is_punct(j + 1, ","):
                            raise _JsTsSyntaxError("invalid_syntax", tokens[j + 1].line, tokens[j + 1].col)
                        elif brace_in_imp == 0 and is_ident(j, "from"):
                            found_from = True
                            if j + 1 >= n or tokens[j + 1].kind != "string":
                                raise _JsTsSyntaxError("invalid_syntax", tokens[j].line, tokens[j].col)
                            imports.append({"specifier": tokens[j + 1].value, "kind": "import", "line": t.line})
                            break
                        if tokens[j].line != t.line and brace_in_imp == 0 and j > i + 1:
                            if tokens[j].kind == "ident" and tokens[j].value in {"const", "let", "var", "function", "class", "export", "import"}:
                                break
                        j += 1
                    if not found_from and i + 1 < n and (is_punct(i + 1, "{") or is_punct(i + 1, "*")):
                        raise _JsTsSyntaxError("invalid_syntax", t.line, t.col)

            # Static export statement (including `export type { Foo } from "./foo"`)
            elif t.value == "export" and (effective_stmt_start or (i > 0 and is_punct(i - 1, "}"))) and not is_member_prop(i):
                uses_esm = True
                start_idx = i + 1
                if start_idx < n and is_ident(start_idx, "type"):
                    start_idx += 1
                if start_idx < n and (is_punct(start_idx, "{") or is_punct(start_idx, "*")):
                    j = start_idx
                    brace_in_exp = 0
                    while j < n and not is_punct(j, ";"):
                        if is_punct(j, "{"):
                            brace_in_exp += 1
                        elif is_punct(j, "}"):
                            brace_in_exp = max(0, brace_in_exp - 1)
                        elif brace_in_exp == 0 and is_ident(j, "from"):
                            if j + 1 >= n or tokens[j + 1].kind != "string":
                                raise _JsTsSyntaxError("invalid_syntax", tokens[j].line, tokens[j].col)
                            imports.append({"specifier": tokens[j + 1].value, "kind": "export_from", "line": t.line})
                            break
                        if tokens[j].line != t.line and brace_in_exp == 0 and j > start_idx:
                            if tokens[j].kind == "ident" and tokens[j].value in {"const", "let", "var", "function", "class", "export", "import"}:
                                break
                        j += 1

            # Control flow structure checks (skip object/interface properties like `{ else: 1, catch: 2 }`)
            if not in_paren and not in_bracket and not is_member_prop(i):
                is_prop_key = i + 1 < n and is_punct(i + 1, ":")
                if t.value == "if" and effective_stmt_start and not is_prop_key:
                    saw_if_at[brace_depth] = True
                elif t.value == "else" and not is_prop_key and not (i + 1 < n and is_punct(i + 1, "(")):
                    if not saw_if_at.get(brace_depth, False) and (i == 0 or not is_punct(i - 1, "}")):
                        raise _JsTsSyntaxError("invalid_syntax", t.line, t.col)
                elif t.value == "try" and effective_stmt_start and not is_prop_key:
                    saw_try_at[brace_depth] = True
                elif t.value in {"catch", "finally"} and not is_prop_key:
                    if not saw_try_at.get(brace_depth, False) and (i == 0 or not is_punct(i - 1, "}")):
                        raise _JsTsSyntaxError("invalid_syntax", t.line, t.col)

        stmt_start = False
        i += 1
    return imports, uses_cjs, uses_esm


def check_js_ts(
    source: str,
    *,
    dialect: JsTsDialect,
    max_depth: int = 64,
    max_tokens: int = 16384,
) -> JsTsCheckResult:
    """Statically check JS/TS/JSX/TSX source and extract static module specifiers."""
    lexer = _Lexer(source, dialect=dialect, max_depth=max_depth, max_tokens=max_tokens)
    try:
        tokens = lexer.tokenize()
        imports, uses_cjs, uses_esm = _check_structure_and_extract(tokens, dialect)
    except _JsTsSyntaxError as exc:
        return JsTsCheckResult(
            ok=False,
            error={"reason": exc.reason, "line": exc.line, "column": exc.col},
        )
    return JsTsCheckResult(
        ok=True,
        error=None,
        imports=imports,
        uses_commonjs=uses_cjs,
        uses_esm=uses_esm,
    )

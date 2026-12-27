"""
plugins/calculator.py — Safe AST-based math calculator plugin.

Adapted from OpenUltron's ultron/tools/calculator.py (Apache License 2.0), with
exponent/factorial caps to guard against CPU/memory exhaustion.
"""
from __future__ import annotations

import ast
import math
import operator
from typing import Any

from core import outcome

_MAX_EXPONENT = 1000
_MAX_FACTORIAL = 170  # math.factorial(171) overflows float64

_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
}

_UNARYOPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}


def _safe_factorial(x: Any) -> int:
    if isinstance(x, bool) or not isinstance(x, (int, float)) or int(x) != x:
        raise ValueError("factorial requires a non-negative integer")
    n = int(x)
    if n < 0 or n > _MAX_FACTORIAL:
        raise ValueError(f"factorial input must be between 0 and {_MAX_FACTORIAL}")
    return math.factorial(n)


_MATH_FUNCS = {
    "abs": abs,
    "round": round,
    "min": min,
    "max": max,
    "sqrt": math.sqrt,
    "log": math.log,
    "ln": math.log,
    "log10": math.log10,
    "log2": math.log2,
    "sin": math.sin,
    "cos": math.cos,
    "tan": math.tan,
    "asin": math.asin,
    "acos": math.acos,
    "atan": math.atan,
    "ceil": math.ceil,
    "floor": math.floor,
    "factorial": _safe_factorial,
}

_MATH_CONSTS = {
    "pi": math.pi,
    "e": math.e,
    "tau": math.tau,
}


def _eval_node(node: ast.AST) -> Any:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
            raise ValueError(f"Unsupported constant: {type(node.value).__name__}")
        return node.value
    if isinstance(node, ast.BinOp):
        left = _eval_node(node.left)
        right = _eval_node(node.right)
        if isinstance(node.op, ast.Pow):
            if abs(right) > _MAX_EXPONENT:
                raise ValueError(f"Exponent magnitude exceeds limit ({_MAX_EXPONENT})")
            return operator.pow(left, right)
        op_fn = _BINOPS.get(type(node.op))
        if op_fn is None:
            raise ValueError(f"Unsupported operator: {type(node.op).__name__}")
        return op_fn(left, right)
    if isinstance(node, ast.UnaryOp):
        op_fn = _UNARYOPS.get(type(node.op))
        if op_fn is None:
            raise ValueError(f"Unsupported unary operator: {type(node.op).__name__}")
        return op_fn(_eval_node(node.operand))
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name):
            raise ValueError("Only direct math function calls are allowed")
        if node.keywords:
            raise ValueError("Keyword arguments are not supported")
        fn = _MATH_FUNCS.get(node.func.id)
        if fn is None:
            raise ValueError(f"Unknown function: {node.func.id}")
        args = [_eval_node(a) for a in node.args]
        return fn(*args)
    if isinstance(node, ast.Name):
        val = _MATH_CONSTS.get(node.id)
        if val is None:
            raise ValueError(f"Unknown identifier: {node.id}")
        return val
    raise ValueError(f"Unsupported expression: {type(node).__name__}")


def safe_eval(expression: str) -> float:
    """Safely evaluate an arithmetic/scientific expression using Python's AST."""
    expr = str(expression or "").strip().replace("^", "**")
    if not expr:
        raise ValueError("Empty expression")
    if len(expr) > 300:
        raise ValueError("Expression is too long")
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"Syntax error: {exc.msg}") from exc
    result = _eval_node(tree.body)
    if isinstance(result, complex):
        raise ValueError("Complex numbers are not supported")
    return float(result)


PLUGIN = {
    "name": "calculator",
    "description": (
        "Evaluate an exact mathematical expression safely without guessing. "
        "Supports +, -, *, /, //, %, ^, **, sqrt, log, ln, log10, log2, "
        "sin, cos, tan, asin, acos, atan, ceil, floor, abs, round, min, max, "
        "factorial, and constants pi, e, tau."
    ),
    "tier": "extra",
    "brief": "Evaluate a math expression safely and accurately.",
    "parameters": {
        "type": "OBJECT",
        "properties": {
            "expression": {
                "type": "STRING",
                "description": "Math expression to evaluate (e.g. '2+3*4', 'sqrt(144)', '2^10').",
            },
        },
        "required": ["expression"],
    },
}


def run(parameters: dict, player=None, session_memory=None) -> str:
    del session_memory
    expression = str((parameters or {}).get("expression", "")).strip()
    if not expression:
        return outcome.failed("calculator", "no expression was provided")
    try:
        val = safe_eval(expression)
        if math.isfinite(val) and val.is_integer():
            rendered = str(int(val))
        else:
            rendered = f"{val:.12g}"
        if player:
            try:
                player.write_log(f"FRIDAY: Calc {expression} = {rendered}")
            except Exception:
                pass
        return outcome.done("calculator", expression=expression, result=rendered)
    except ZeroDivisionError:
        return outcome.failed("calculator", "division by zero", expression=expression)
    except (ValueError, OverflowError, TypeError) as exc:
        return outcome.failed("calculator", str(exc), expression=expression)

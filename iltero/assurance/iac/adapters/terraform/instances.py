"""Which instances of a repeated resource or module a reference names.

``count`` and ``for_each`` make several instances of one resource. A plan's configuration writes the resource once,
and lists the references of an expression in order. Terraform writes an index in that list in one of two ways:

- A fixed index is part of the reference: ``aws_x.y["a"].id``, then its shorter forms ``aws_x.y["a"]`` and
  ``aws_x.y``.
- An index computed from the reader's own key is a reference of its own, right after what it indexes: ``aws_x.y``,
  then ``each.key``, ``each.value`` or ``count.index``.

``each.value`` as an index can be any key, because a ``for_each`` map can give an instance the key of another one. So it
names no instance. The plan does not show whether it is an index or another choice of the expression, such as
``x ? aws_x.y.id : each.value``, so what the ``for_each`` holds is read too.

The plan does not show the expression itself, so ``each.key`` and ``count.index`` are a reading of the most common use.
These are read as ``aws_x.y[each.key]`` too, and can link the wrong instance:

- a key that was computed, such as ``aws_x.y[count.index + 1]``;
- every instance and then the key, such as ``"${join(",", aws_x.y[*].id)} ${each.key}"``;
- an index on a list a module passes, when the list is sorted, filtered or joined with others.

The plan writes ``each.key`` alike when it is an index and when it is a value, such as a name in a set. Where it chooses
no instance, it can be the name of another resource, so what the rest of the expression names is recorded as not shown.
A correct text such as ``"${module.a.name}/${each.key}"`` loses its sure link this way. The key never makes a link where
the rest of the expression names no resource.

A ``local`` value or a data source is not followed. A resource that stands beside one in an expression is linked as if
it stood alone.

A link read by a key is recorded as inferred, never as shown. When no instance has the key, the reference may name any
of them. Every one is then linked, and the record says that the plan does not show which one is meant. The same holds
for ``count.index`` between resources that have different numbers of instances, because the index was then likely
changed, as in ``aws_x.y[count.index + 1]``. Only the instances the plan lists are counted. A plan made for some targets
leaves instances out, and a module instance with no resources in it is not listed, so the numbers can look equal there.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Mapping
from typing import Literal, NamedTuple, TypeAlias

_INDEX_PATTERN = r'\[(?:"(?:[^"\\]|\\.)*"|[^\[\]]*)\]'
# An index in an address: ``[0]``, ``["key"]``.
_INDEX = re.compile(_INDEX_PATTERN)
# One module step of an instance address: ``module.notify["primary"]``.
_MODULE_STEP = re.compile(rf"module\.[^.\[]+(?:{_INDEX_PATTERN})?")
# One step of an address, a module or the resource itself, with the index it may carry.
_STEP = re.compile(rf"((?:data\.)?[^.\[\]]+\.[^.\[\]]+)({_INDEX_PATTERN})?(?:\.|$)")
# What a reference starts with, a resource, a module or an input, and the index on it.
_ROOT = re.compile(rf"([^.\[\]]+\.[^.\[\]]+)({_INDEX_PATTERN})?")
_QUOTED_NUMBER = re.compile(r'"(0|[1-9][0-9]*)"')
# One attribute, with nothing after it.
_ONE_ATTRIBUTE = re.compile(r"\.([^.\[\]]+)")
COUNT_INDEX = "count.index"
EACH_VALUE = "each.value"
EACH_KEY = "each.key"
# The references that stand for the reader's own key.
_OWN_KEY_REFERENCES = frozenset({EACH_KEY, COUNT_INDEX})
# What a reference that names a whole resource, and none of its attributes, reads.
WHOLE_RESOURCE = ""


class Key(NamedTuple):
    """The index a reference puts on a step of an address, and how sure it is.

    - ``fixed``: the index was written on that step. ``value`` is the key.
    - ``likely``: the index was written on an input or an output that holds the resource. ``value`` is the key.
    - ``own``: the index is the reader's own key. ``value`` is the address of the reader, without any index.

    ``is_number`` says that the index is a number. On a list, a number is a position, and the position changes when
    lists are joined. A name does not change.

    ``can_be_a_value`` says that the key can also be a value of its own, such as a bucket's name in
    ``x ? aws_x.y.id : each.key``.
    """

    kind: Literal["fixed", "likely", "own"]
    value: str
    is_number: bool = False
    can_be_a_value: bool = False


class Step(NamedTuple):
    """One step of a configured address, ``module.a`` or ``aws_x.y``, and the index a reference puts on it."""

    name: str
    key: Key | None = None


class Reference(NamedTuple):
    """One reference of an expression, in its longest form, and the index that follows it.

    ``key`` is never the fixed index that ``text`` itself has on its resource or module.
    """

    text: str
    key: Key | None = None


# A configured resource with the indexes a reference names it by.
Target: TypeAlias = tuple[Step, ...]


class Read(NamedTuple):
    """A configured resource a reference names, and which of its attributes the reference reads.

    ``attribute`` is ``WHOLE_RESOURCE`` for the resource itself. It is ``None`` when the plan does not show which one.
    ``shown`` is false when the same expression can hold the name of another resource that the plan does not show.
    """

    target: Target
    attribute: str | None
    shown: bool = True


# A planned instance's address: each step's name and its key.
InstanceSteps: TypeAlias = tuple[tuple[str, str | None], ...]
# How many instances a resource or module has, by the module instance it is in and its name.
InstanceNumbers: TypeAlias = Mapping[tuple[InstanceSteps, str], int]
# A module instance's address: each step as the plan writes it, and without its index.
ModuleSteps: TypeAlias = tuple[tuple[str, str], ...]


def base_address(address: str) -> str:
    """``module.a["k"].aws_x.y[0]`` → ``module.a.aws_x.y``: the address as the configuration writes it."""
    return _INDEX.sub("", address)


def configured_address(target: Target) -> str:
    """The address of ``target`` as the configuration writes it."""
    return ".".join(step.name for step in target)


def _key(index: str) -> str:
    """The key inside an index. Terraform reads ``["0"]`` and ``[0]`` as the same key, so they are written alike."""
    inside = index[1:-1]
    number = _QUOTED_NUMBER.fullmatch(inside)
    return number.group(1) if number else inside


def instance_steps(address: str) -> InstanceSteps:
    """The steps of a planned instance's address, each with its key or ``None``."""
    return tuple((name, _key(index) if index else None) for name, index in _STEP.findall(address))


def instance_numbers(instances: Iterable[InstanceSteps]) -> InstanceNumbers:
    """How many instances each repeated resource and module has, within each instance of the module it is in."""
    keys: dict[tuple[InstanceSteps, str], set[str | None]] = {}
    for steps in instances:
        for at, (name, key) in enumerate(steps):
            keys.setdefault((steps[:at], name), set()).add(key)
    return {step: len(found) for step, found in keys.items()}


def is_instance_address(address: str) -> bool:
    """Whether ``address`` reads as steps with an index each, and nothing else."""
    return ".".join(name for name, _ in _STEP.findall(address)) == base_address(address)


def repeated_addresses(instances: Iterable[InstanceSteps]) -> frozenset[str]:
    """The configured address of every resource and module that has an index in the plan."""
    found: set[str] = set()
    for steps in instances:
        address = ""
        for name, key in steps:
            address = f"{address}.{name}" if address else name
            if key is not None:
                found.add(address)
    return frozenset(found)


def root_of(reference: str) -> tuple[str, Key | None, str]:
    """What a reference starts with, the index on it, and the rest: ``module.a["k"].id`` → ``module.a``, k, ``.id``."""
    found = _ROOT.match(reference)
    if found is None:
        return reference, None, ""
    index = found.group(2)
    return found.group(1), Key("fixed", _key(index)) if index else None, reference[found.end() :]


def attribute_read(rest: str) -> str | None:
    """The one attribute that ``rest``, what follows the root of a reference, reads. ``None`` for anything deeper."""
    if rest == "":
        return WHOLE_RESOURCE
    found = _ONE_ATTRIBUTE.fullmatch(rest)
    return found.group(1) if found else None


def read_through(inner: str | None, rest: str) -> str | None:
    """The attribute that ``rest`` reads from a value that already holds the attribute ``inner`` of a resource."""
    leading = _INDEX.match(rest)
    rest = rest[leading.end() :] if leading else rest
    if rest == "":
        return inner
    return attribute_read(rest) if inner == WHOLE_RESOURCE else None


def _longest_forms(references: list[str]) -> list[str]:
    """The references without the shorter forms Terraform repeats after each one."""
    longest: list[str] = []
    before = ""
    for reference in references:
        shorter = before.startswith((f"{reference}[", f"{reference}."))
        # After ``module.a["k"].id`` Terraform stops at ``module.a["k"]``. A ``module.a`` that follows is a new one.
        new_module = (
            shorter
            and reference.startswith("module.")
            and before.startswith(f"{reference}[")
            and root_of(before)[2] == ""
            and longest[-1] != before
        )
        if not shorter or new_module:
            longest.append(reference)
        before = reference
    return longest


def takes_an_index(reference: str) -> bool:
    """Whether an index right after ``reference`` can choose an instance: a whole resource or module, an input or an
    output. An index after a resource's attribute chooses a part of that attribute."""
    root, key, rest = root_of(reference)
    if root.startswith("module."):
        return not _INDEX.search(rest)
    return key is None and (root.startswith("var.") or rest == "")


def _likely(index: str) -> Key:
    key = _key(index)
    return Key("likely", key, key.isdecimal())


def expression_references(references: list[str], reader: str | None) -> list[Reference]:
    """The references of one expression, each with the index the expression puts after it.

    ``reader`` is the resource or module call the expression is written in. It is ``None`` where the language allows
    no ``each`` or ``count``, as in an output.
    """
    longest = _longest_forms(references)
    found = []
    used_as_an_index = False
    for at, text in enumerate(longest):
        if used_as_an_index:
            used_as_an_index = False
            continue
        after = longest[at + 1] if at + 1 < len(longest) else ""
        root, _, rest = root_of(text)
        written = _INDEX.search(rest) if root.startswith("module.") else None
        if reader is not None and after in _OWN_KEY_REFERENCES and takes_an_index(text):
            found.append(Reference(text, Key("own", reader, after == COUNT_INDEX, after == EACH_KEY)))
            used_as_an_index = True
        elif written is not None:
            found.append(Reference(text, _likely(written.group())))
        elif root.startswith("var.") and (index := _INDEX.search(text)) is not None:
            found.append(Reference(text, _likely(index.group())))
        else:
            found.append(Reference(text))
    return found


def _open_step(target: Target, written_in: str, repeated: frozenset[str]) -> int | None:
    """The position of the first repeated step of ``target`` that has no key, or ``None``.

    ``written_in`` is the module the reference is written in. A step that leads to that module never takes a key,
    because the reader is inside it already.
    """
    address = ""
    for at, step in enumerate(target):
        address = f"{address}.{step.name}" if address else step.name
        if step.key is None and address in repeated and not written_in.startswith(f"{address}."):
            return at
    return None


def _resource_type(target: Target) -> str:
    return target[-1].name.partition(".")[0]


def with_key(targets: Collection[Target], key: Key, written_in: str, repeated: frozenset[str]) -> dict[Target, Target]:
    """Each target one reference resolved to, with ``key`` on the repeated resource or module the index chooses from.

    The targets stay without the key when several repeated resources could take it. They also stay without a number
    when a resource of the same type that is not repeated is joined in the same list.
    """
    open_steps = {target: _open_step(target, written_in, repeated) for target in targets}
    chosen_from = {configured_address(target[: at + 1]) for target, at in open_steps.items() if at is not None}
    repeated_types = {_resource_type(target) for target, at in open_steps.items() if at is not None}
    other_types = {_resource_type(target) for target, at in open_steps.items() if at is None}
    if len(chosen_from) != 1 or (key.is_number and repeated_types & other_types):
        return {target: target for target in targets}
    return {
        target: target if at is None else (*target[:at], Step(target[at].name, key), *target[at + 1 :])
        for target, at in open_steps.items()
    }


def module_steps(module: object) -> ModuleSteps:
    """The steps of a module instance's address, each as it is written and as the configuration writes it."""
    found = _MODULE_STEP.findall(module) if isinstance(module, str) else []
    return tuple((step, base_address(step)) for step in found)


def compatible_instances(source: ModuleSteps, target: ModuleSteps) -> bool:
    """Whether a reference written in one module instance can reach a resource in another. Inside one repeated module,
    ``module.a["x"]`` never reaches ``module.a["y"]``. Two different modules can always reach each other, through their
    inputs and outputs."""
    for (mine, my_call), (other, other_call) in zip(source, target, strict=False):
        if mine != other:
            return my_call != other_call
    return True


def _own_step(reader: str, source: InstanceSteps) -> int | None:
    """The position of the step of ``source`` that ``reader`` names."""
    address = ""
    for at, (name, _) in enumerate(source):
        address = f"{address}.{name}" if address else name
        if address == reader:
            return at
    return None


def _number_at(steps: InstanceSteps, at: int, numbers: InstanceNumbers) -> int:
    return numbers.get((steps[:at], steps[at][0]), 0)


class Named(NamedTuple):
    """The planned instances one reference can name, by position."""

    possible: frozenset[int]
    """Every instance the reference can name, by its address and its fixed indexes."""
    likely: frozenset[int]
    """The ones that also have the key the reference is read with. The same as ``possible`` when it has no such key,
    when no instance has it, or when it is a ``count.index`` between different numbers of instances."""
    shown: bool = True
    """False when no instance has the key and the key can be a value of its own. The reference may then name none."""


def named_instances(
    target: Target, source: InstanceSteps, candidates: Iterable[tuple[int, InstanceSteps]], numbers: InstanceNumbers
) -> Named:
    """The candidates, each a position and an instance's steps, that ``target`` can name when ``source`` reads it."""
    fixed: list[tuple[int, str]] = []
    expected: list[tuple[int, str | None]] = []
    # Each step read with ``count.index``, and how many instances the reader has.
    counted: list[tuple[int, int]] = []
    for at, step in enumerate(target):
        if step.key is None:
            continue
        if step.key.kind == "fixed":
            fixed.append((at, step.key.value))
        elif step.key.kind == "likely":
            expected.append((at, step.key.value))
        else:
            own = _own_step(step.key.value, source)
            expected.append((at, None if own is None else source[own][1]))
            if own is not None and step.key.is_number:
                counted.append((at, _number_at(source, own, numbers)))
    held = [(position, steps) for position, steps in candidates if all(steps[at][1] == key for at, key in fixed)]
    possible = frozenset(position for position, _ in held)
    if expected and all(key is not None for _, key in expected):
        chosen = [(position, steps) for position, steps in held if all(steps[at][1] == key for at, key in expected)]
        if any(_number_at(steps, at, numbers) != number for _, steps in chosen for at, number in counted):
            return Named(possible, possible)
        if chosen:
            return Named(possible, frozenset(position for position, _ in chosen))
        return Named(possible, possible, not any(step.key and step.key.can_be_a_value for step in target))
    return Named(possible, possible)

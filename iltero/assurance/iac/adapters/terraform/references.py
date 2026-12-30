"""Which resources refer to which, read from a plan's ``configuration`` block.

A resource's configuration lists what it refers to: other resources, module
inputs (``var.x``), module outputs (``module.m.out``). A module input is
followed up to the call that sets it, and a module output down to the
expression that defines it, until resources are reached. ``each.value`` and
``each.key`` are followed to what the ``for_each`` repeats over. What a module
call itself depends on (``depends_on``, ``count``, ``for_each``) reaches every
resource inside the module. The result, per configured resource, is each place
a reference is written in and the resources that place reads. ``matches.py``
decides which planned instances those are.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from typing import Any, NamedTuple

from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH

from iltero.assurance.iac.adapters.terraform.instances import (
    EACH_KEY,
    EACH_VALUE,
    WHOLE_RESOURCE,
    Key,
    Read,
    Reference,
    Step,
    Target,
    attribute_read,
    base_address,
    expression_references,
    instance_steps,
    read_through,
    root_of,
    takes_an_index,
    with_key,
)
from iltero.assurance.iac.readings import (
    VIA_COUNT,
    VIA_DEPENDS_ON,
    VIA_FOR_EACH,
    VIA_MODULE,
    VIA_PROVISIONER,
)
from iltero.core.exceptions import InvalidInputError

# First segments of a reference that never name a managed resource.
_NOT_A_RESOURCE = frozenset({"local", "data", "each", "count", "path", "terraform", "self", "ephemeral", "action"})
# The most targets one reference keeps apart by their indexes. Nested modules can multiply them without end.
MAX_INDEXED_TARGETS = 10_000
# The most resources the arguments of one plan's configuration read together, counted once for each argument.
MAX_READS = 2_000_000


class Written(NamedTuple):
    """One place of a resource's configuration, and the resources it reads.

    ``place`` is the name of an argument, or one of ``readings.NOT_AN_ARGUMENT``. A resource can have several of one
    place: each address in a ``depends_on`` is a statement of its own.
    """

    place: str
    reads: frozenset[Read]


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _references(expression: Any, found: list[list[str]]) -> None:
    """Collect every ``references`` list under an expression tree; a constant value is never a reference."""
    if isinstance(expression, dict):
        refs = expression.get("references")
        if isinstance(refs, list):
            found.append(_strings(refs))
        for key, value in expression.items():
            if key != "constant_value":
                _references(value, found)
    elif isinstance(expression, list):
        for value in expression:
            _references(value, found)


def _reference_lists(expression: Any) -> list[list[str]]:
    lists: list[list[str]] = []
    _references(expression, lists)
    return lists


def _strings(value: Any) -> list[str]:
    found = [item for item in value if isinstance(item, str)] if isinstance(value, list) else []
    if any(len(item) > ADDRESS_MAX_LENGTH for item in found):
        raise InvalidInputError(
            f"The plan's configuration has a reference longer than {ADDRESS_MAX_LENGTH} characters."
        )
    return found


def modules_by_prefix(configuration: Any) -> dict[str, dict[str, Any]]:
    """Every module in the configuration by its address prefix (``""`` for the root, ``module.a.`` below it)."""
    modules: dict[str, dict[str, Any]] = {}

    def walk(module: dict[str, Any], prefix: str) -> None:
        if len(prefix) > ADDRESS_MAX_LENGTH:
            raise InvalidInputError(
                f"The plan's configuration has a module address longer than {ADDRESS_MAX_LENGTH} characters."
            )
        modules[prefix] = module
        for name, call in _mapping(module.get("module_calls")).items():
            walk(_mapping(_mapping(call).get("module")), f"{prefix}module.{name}.")

    walk(_mapping(_mapping(configuration).get("root_module")), "")
    return modules


def _call_of(prefix: str) -> tuple[str, str]:
    """The parent prefix and call name of a module prefix: ``module.a.module.b.`` → (``module.a.``, ``b``)."""
    parent, _, name = prefix[:-1].rpartition("module.")
    return parent, name


def _module_steps(prefix: str) -> Target:
    """The module steps of a prefix: ``module.a.module.b.`` → ``module.a``, ``module.b``."""
    return tuple(Step(name) for name, _ in instance_steps(prefix[:-1])) if prefix else ()


class _Resolver:
    """Follow references through module inputs and outputs down to resources.

    ``repeated`` holds the configured address of every resource and module that has several instances.
    """

    def __init__(self, configuration: Any, repeated: frozenset[str]) -> None:
        self.modules = modules_by_prefix(configuration)
        self.repeated = repeated
        self._resolved: dict[tuple[Reference, str], frozenset[Read]] = {}
        self._repeated_over: dict[str, frozenset[Read]] = {}
        # What each resource and module call repeats over, and the module that is written in.
        self._for_each: dict[str, tuple[Any, str]] = {}
        for prefix, module in self.modules.items():
            for name, call in _mapping(module.get("module_calls")).items():
                self._for_each[f"{prefix}module.{name}"] = (_mapping(call).get("for_each_expression"), prefix)
            for resource in configured_resources(module):
                self._for_each[f"{prefix}{resource['address']}"] = (resource.get("for_each_expression"), prefix)

    def resources(self, reference: Reference, prefix: str) -> frozenset[Read]:
        """The configured resources a reference written in module ``prefix`` points at, each with its indexes."""
        known = self._resolved.get((reference, prefix))
        if known is not None:
            return known
        # A reference that leads back to itself finds this empty answer and stops there.
        self._resolved[(reference, prefix)] = frozenset()
        found = self._follow(reference, prefix)
        if len(found) > MAX_INDEXED_TARGETS:
            found = {Read(tuple(Step(step.name) for step in read.target), None, read.shown) for read in found}
        self._resolved[(reference, prefix)] = frozenset(found)
        return self._resolved[(reference, prefix)]

    def _follow(self, reference: Reference, prefix: str) -> Collection[Read]:
        root, fixed, rest = root_of(reference.text)
        kind, _, name = root.partition(".")
        if kind in _NOT_A_RESOURCE or not name:
            return set()
        if kind == "var":
            found = _through(self._through_input(name, prefix), rest)
        elif kind == "module":
            if rest and not rest.startswith("."):
                raise InvalidInputError("The plan's configuration has a module reference that the CLI cannot read.")
            output = base_address(rest).split(".")[1] if rest else None
            if output is None and fixed is None and f"{prefix}{root}" in self.repeated:
                # The index after a repeated module chooses one of its instances, whatever its outputs hold.
                return self._through_output(name, reference.key, None, prefix)
            inside = self._through_output(name, fixed, output, prefix)
            found = _through(inside, rest[len(output) + 1 :] if output is not None else "")
        else:
            found = {Read((*_module_steps(prefix), Step(root, fixed)), attribute_read(rest))}
        if reference.key is None:
            return found
        keyed = with_key({read.target for read in found}, reference.key, prefix, self.repeated)
        # An index computed from the reader's own key hides what is read after it.
        hidden = reference.key.kind == "own"
        return {
            read._replace(target=keyed[read.target], attribute=None if hidden else read.attribute) for read in found
        }

    def _through_input(self, name: str, prefix: str) -> set[Read]:
        """A module input is whatever the calling module passed for it; a root variable is a value, not a resource."""
        if prefix == "":
            return set()
        parent, call_name = _call_of(prefix)
        call = _mapping(_mapping(self.modules.get(parent, {}).get("module_calls")).get(call_name))
        return self.all(_mapping(call.get("expressions")).get(name), parent, prefix[:-1])

    def _through_output(self, name: str, key: Key | None, output: str | None, prefix: str) -> set[Read]:
        """A module output is whatever its expression refers to, in the module instance ``key`` names; a whole
        module is every output."""
        child = f"{prefix}module.{name}."
        outputs = _mapping(self.modules.get(child, {}).get("outputs"))
        chosen = [outputs.get(output)] if output is not None else list(outputs.values())
        call = _module_steps(child)
        found: set[Read] = set()
        for expression in chosen:
            for target, attribute, shown in self.all(_mapping(expression).get("expression"), child, None):
                inside = target[: len(call)] == call
                placed = (*call[:-1], Step(call[-1].name, key), *target[len(call) :]) if inside else target
                # A whole module does not show which of its outputs is read.
                found.add(Read(placed, attribute if output is not None else None, shown))
        return found

    def all(self, expression: Any, prefix: str, reader: str | None) -> set[Read]:
        """Every resource an expression tree refers to, resolved in module ``prefix``. ``reader`` is the resource or
        module call the expression is written in, or ``None`` in an output."""
        found: set[Read] = set()
        for refs in _reference_lists(expression):
            named: set[Read] = set()
            key_can_be_a_value = False
            for reference in expression_references(refs, reader):
                root, _, rest = root_of(reference.text)
                if reader is not None and root in (EACH_VALUE, EACH_KEY):
                    named |= _through(self.repeated_over(reader), rest)
                    continue
                read = self.resources(reference, prefix)
                named |= read
                key = reference.key
                if key is not None and key.can_be_a_value and not any(_has(each, key) for each in read):
                    key_can_be_a_value = True
            if named and key_can_be_a_value and reader is not None:
                # The key chose no instance, so it can be a name of its own: ``x ? module.a.id : each.key``. A resource
                # is read here only when the ``for_each`` shows which attribute the key can be.
                held = {each for each in self.repeated_over(reader) if each.attribute not in (WHOLE_RESOURCE, None)}
                named = {each._replace(shown=False) for each in named | held}
            found |= named
        return found

    def repeated_over(self, reader: str) -> frozenset[Read]:
        """What the ``for_each`` of the resource or module call ``reader`` refers to. Repeating over a whole resource or
        module gives ``reader`` the same keys."""
        known = self._repeated_over.get(reader)
        if known is not None:
            return known
        # A ``for_each`` that leads back to itself finds this empty answer and stops there.
        self._repeated_over[reader] = frozenset()
        expression, prefix = self._for_each.get(reader, (None, ""))
        own = Key("own", reader)
        found: set[Read] = set()
        for refs in _reference_lists(expression):
            for ref in expression_references(refs, None):
                if not takes_an_index(ref.text):
                    found |= self.resources(ref, prefix)
                    continue
                # ``each.value`` is one whole instance, so what is read after it is read from that instance.
                whole = {read.target: read.attribute for read in self.resources(ref, prefix)}
                keyed = self.resources(Reference(ref.text, own), prefix)
                plain = WHOLE_RESOURCE if set(whole.values()) == {WHOLE_RESOURCE} else None
                found |= {Read(read.target, plain, read.shown) for read in keyed}
        self._repeated_over[reader] = frozenset(found)
        return self._repeated_over[reader]


def _has(read: Read, key: Key) -> bool:
    return any(step.key == key for step in read.target)


def _through(reads: Iterable[Read], rest: str) -> set[Read]:
    """What ``rest`` reads from a value that holds ``reads``."""
    return {read._replace(attribute=read_through(read.attribute, rest)) for read in reads}


def configured_resources(module: dict[str, Any]) -> list[dict[str, Any]]:
    """The resources one module of the configuration declares."""
    resources = module.get("resources") or []
    return [each for each in resources if isinstance(each, dict) and isinstance(each.get("address"), str)]


def _module_level(resolver: _Resolver, prefix: str) -> list[Written]:
    """What the calls leading to a module depend on: ``depends_on``, ``count`` and ``for_each`` of each call."""
    written: list[Written] = []
    while prefix:
        parent, name = _call_of(prefix)
        call = _mapping(_mapping(resolver.modules.get(parent, {}).get("module_calls")).get(name))
        reader = prefix[:-1]
        written += _depended_on(resolver, call.get("depends_on"), parent, VIA_MODULE)
        written.append(Written(VIA_MODULE, frozenset(resolver.all(call.get("count_expression"), parent, reader))))
        written.append(Written(VIA_MODULE, resolver.repeated_over(reader)))
        prefix = parent
    return written


def _depended_on(resolver: _Resolver, addresses: Any, prefix: str, place: str) -> list[Written]:
    """The resources a ``depends_on`` lists, each on its own: it names every one of them."""
    return [
        Written(place, resolver.resources(reference, prefix))
        for reference in expression_references(_strings(addresses), None)
    ]


def configured_references(configuration: Any, repeated: frozenset[str]) -> dict[str, list[Written]]:
    """For each configured resource address, the places that refer to other resources and what each place reads."""
    resolver = _Resolver(configuration, repeated)
    references: dict[str, list[Written]] = {}
    reads = 0
    for prefix, module in resolver.modules.items():
        inherited = _module_level(resolver, prefix)
        for resource in configured_resources(module):
            reader = f"{prefix}{resource['address']}"
            written = [
                Written(attribute, frozenset(resolver.all(expression, prefix, reader)))
                for attribute, expression in _mapping(resource.get("expressions")).items()
            ]
            counted = resolver.all(resource.get("count_expression"), prefix, reader)
            written.append(Written(VIA_COUNT, frozenset(counted)))
            written.append(Written(VIA_FOR_EACH, resolver.repeated_over(reader)))
            written += _depended_on(resolver, resource.get("depends_on"), prefix, VIA_DEPENDS_ON)
            for provisioner in resource.get("provisioners") or []:
                # Each argument's expression is read on its own, so an argument named ``constant_value`` is a name.
                for expression in _mapping(_mapping(provisioner).get("expressions")).values():
                    written.append(Written(VIA_PROVISIONER, frozenset(resolver.all(expression, prefix, reader))))
            references[reader] = [each for each in (*written, *inherited) if each.reads]
            reads += sum(len(each.reads) for each in written)
            if reads > MAX_READS:
                raise InvalidInputError(f"The configuration's arguments read more than {MAX_READS} resources.")
    return references

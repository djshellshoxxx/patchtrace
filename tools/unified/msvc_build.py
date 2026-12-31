"""Builds the fixture pairs of the live check with cl.exe, or with clang for the same target where there is no Windows.

usage: python tools/unified/msvc_build.py --compiler cl|clang --out DIR

Stdlib only. It runs the compiler and the linker and nothing that they made. `build.json` in DIR lists the pairs for
`tools/live_msvc_check.py`; per DLL there are the map file of the linker and the listing of the compiler."""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NamedTuple

SOURCES = Path(__file__).resolve().parents[2] / 'tests' / 'fixtures' / 'unified' / 'msvc'
SIDES = ('old', 'new')
SUFFIX = {'c': '.c', 'cpp': '.cpp'}
TARGET = '--target=x86_64-pc-windows-msvc'
# What the C runtime has and an image without it needs. The name in the archive -> the DLL and its functions.
IMPORTS = {'kernel32': ('kernel32.dll', ('GetTickCount', 'GetCurrentThreadId', 'GetCurrentProcessId',
                                         'OutputDebugStringA')),
           'vcruntime': ('vcruntime140.dll', ('__C_specific_handler', '__CxxFrameHandler3', '_CxxThrowException',
                                              '__std_terminate'))}


class Variant(NamedTuple):
    """One pair. The options are chosen so that every form of the tables occurs; `clang` is None when it has no such
    form. `forms` are the ones for which the pair exists: the checker asks the image for them (`msvc_image.form_of`),
    because a compiler or a linker that does not take an option goes on without it. clang makes other forms."""
    name: str
    source: str                     # c | cpp
    cl: tuple[str, ...]
    forms: tuple[str, ...]
    link: tuple[str, ...] = ()
    clang: tuple[str, ...] | None = None
    clang_forms: tuple[str, ...] = ()


# /EHs and not /EHsc for C++. Every form is an extern "C" function, so that the map and the listing have a short name,
# and c in /EHsc says that such a function never throws. The forms do throw, so cl could leave out their cleanups.
VARIANTS = (
    Variant('c-o2', 'c', ('/O2',), ('tables-in-code',), clang=('-O2',), clang_forms=('tables-in-data',)),
    # /guard:cf turns the calls through pointers into calls through a dispatch slot. cl makes comparisons of every
    # `switch` for /O1 (19.52), so its pair has no table.
    Variant('c-o1-cfg', 'c', ('/O1', '/guard:cf'), ('guard-calls',), ('/guard:cf',),
            ('-Oz', '-Xclang', '-cfguard'), ('tables-in-data', 'guard-calls')),
    # The tables lie in .rdata instead of behind the code. A cl that does not know the option warns and goes on.
    Variant('c-o2-rdata', 'c', ('/O2', '/guard:cf', '/jumptablerdata'), ('tables-in-data', 'guard-calls'),
            ('/guard:cf',)),
    # Every call goes through a jump of the incremental link table.
    Variant('c-o2-ilt', 'c', ('/O2',), ('link-table',), ('/INCREMENTAL',)),
    Variant('cpp-o2-fh4', 'cpp', ('/O2', '/EHs', '/d2FH4'), ('frame-handler-4', 'synchronous', 'cleanup')),
    Variant('cpp-o2-fh3', 'cpp', ('/O2', '/EHs', '/d2FH4-'), ('frame-handler-3', 'synchronous', 'cleanup'), (),
            ('-O2', '-fexceptions', '-fcxx-exceptions'), ('frame-handler-3', 'synchronous', 'cleanup')),
    # /EHa: handlers and cleanups also run for a fault of the processor. clang has no such mode.
    Variant('cpp-o1-eha', 'cpp', ('/O1', '/EHa', '/guard:cf'), ('asynchronous', 'cleanup', 'guard-calls'),
            ('/guard:cf',), ('-Oz', '-fexceptions', '-fcxx-exceptions', '-Xclang', '-cfguard'),
            ('cleanup', 'guard-calls')),
)


def cl_command(variant: Variant, side: str, stem: str) -> list[str]:
    """One call of cl, which starts the linker from its own directory."""
    # Two functions with the same code stay two: an expectation belongs to one name. The linker gives up /INCREMENTAL
    # when it gets one of the /OPT options, and an incremental link folds nothing anyway.
    linked = () if '/INCREMENTAL' in variant.link else ('/INCREMENTAL:NO', '/BREPRO', '/OPT:REF', '/OPT:NOICF')
    return ['cl', '/nologo', '/LD', '/MD', '/GS', *variant.cl, '/FAcs', f'/Fa{stem}.lst', f'/Fo{stem}.obj',
            f'/Fe{stem}.dll', str(SOURCES / f'{variant.source}_{side}{SUFFIX[variant.source]}'), 'kernel32.lib',
            '/link', f'/MAP:{stem}.map', *linked, *variant.link]


def run(command: Sequence[str], directory: Path) -> str:
    print('+ ' + subprocess.list2cmdline(command), flush=True)
    done = subprocess.run(command, cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    text = done.stdout.decode('utf-8', 'replace').strip()
    if text:
        print(text, flush=True)
    if done.returncode:
        raise SystemExit(f'{command[0]} failed with {done.returncode}')
    return text


def build_cl(variant: Variant, side: str, stem: str, directory: Path) -> None:
    run(cl_command(variant, side, stem), directory)


def build_clang(variant: Variant, side: str, stem: str, directory: Path) -> None:
    """The listing is the assembly text, with the labels of the blocks as symbols: so the map file has their places."""
    common = [TARGET, '-ffunction-sections', '-fstack-protector', *variant.clang]
    source = SOURCES / f'{variant.source}_{side}{SUFFIX[variant.source]}'
    run(['clang', *common, '-S', '-o', f'{stem}.lst', str(source)], directory)
    listing = directory / f'{stem}.lst'
    text = listing.read_text(encoding='utf-8').replace('.LBB', 'LBB')
    listing.write_text(text, encoding='utf-8', newline='\n')
    run(['clang', TARGET, '-x', 'assembler', '-c', '-o', f'{stem}.obj', listing.name], directory)
    run(['lld-link', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/brepro', '/opt:ref', '/opt:noicf',
         f'/map:{stem}.map', f'/out:{stem}.dll', f'{stem}.obj', 'support.obj', *(f'{name}.lib' for name in IMPORTS)],
        directory)


def prepare_clang(directory: Path) -> None:
    for name, (dll, functions) in IMPORTS.items():
        definition = '\n'.join((f'LIBRARY {dll}', 'EXPORTS', *functions, ''))
        (directory / f'{name}.def').write_text(definition, encoding='utf-8', newline='\n')
        run(['llvm-dlltool', '-m', 'i386:x86-64', '-d', f'{name}.def', '-l', f'{name}.lib'], directory)
    run(['clang', TARGET, '-O2', '-c', '-o', 'support.obj', str(SOURCES / 'clang_support.c')], directory)


def compiler_of(directory: Path, compiler: str, stem: str) -> str:
    """cl says it in the first line of its listing."""
    if compiler == 'clang':
        return run(['clang', '--version'], directory).splitlines()[0]
    first = (directory / f'{stem}.lst').read_text(encoding='utf-8', errors='replace')[:400]
    match = re.search(r'Compiler Version (\S+)', first)
    return f'cl {match[1]}' if match else 'cl of an unknown version'


def build(compiler: str, directory: Path) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    make = build_cl if compiler == 'cl' else build_clang
    if compiler == 'clang':
        prepare_clang(directory)
    pairs, stem = [], ''
    for variant in VARIANTS:
        if compiler == 'clang' and variant.clang is None:
            continue
        for side in SIDES:
            stem = f'{variant.name}_{side}'
            make(variant, side, stem, directory)
        options = variant.clang if compiler == 'clang' else (*variant.cl, *variant.link)
        pairs.append({'name': variant.name, 'source': variant.source, 'options': ' '.join(options or ()),
                      'forms': variant.clang_forms if compiler == 'clang' else variant.forms})
    document = {'contract': 'msvc-pairs/2', 'compiler': compiler_of(directory, compiler, stem), 'pairs': pairs}
    (directory / 'build.json').write_text(json.dumps(document, indent=1) + '\n', encoding='utf-8', newline='\n')
    return document


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--compiler', choices=('cl', 'clang'), required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args(argv)
    document = build(args.compiler, args.out.resolve())
    print(f'{len(document["pairs"])} pairs with {document["compiler"]}')
    return 0


if __name__ == '__main__':
    sys.exit(main())

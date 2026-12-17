"""Build a separate Ghidra ARM64 language for the newer kernel instructions."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess


def extension():
    # Match the architecture's default PAC visibility and use explicit userops
    # for operations whose full pointer semantics cannot be represented in C.
    yield '''
define pcodeop AddPointerTag;
define pcodeop SignReturnIBPC;
define pcodeop AuthReturnIBPC;
define pcodeop GXFEnter;
define pcodeop GXFExit;
# CVMS contains one Apple-specific word immediately before the common
# continuation. Keep it visible as an opaque operation. No register or
# system-state effects are inferred from this encoding.
define pcodeop AppleOpaqueD5940000;
:apple_d5940000 is b_0031=0xd5940000 {
    AppleOpaqueD5940000();
}
# Apple GXF encodings. Treat register effects as opaque and retain the
# low selector bits seen in RTKit. A GEXIT ends this flow, not a normal RET.
:genter b_0004 is b_2131=1 & b_1620=0 & b_1015=5 & b_0509=1 & b_0004 {
    local selector:8 = b_0004;
    x0 = GXFEnter(selector,x0,x1,x2,x3,x4,x5,x6,x7);
}
:gexit is b_0031=0x00201400 {
    local target:8 = GXFExit(x0,x1);
    return [target];
}
:pacibsppc is b_0031=0xdac1a7fe {
    local site:8 = inst_start;
    SignReturnIBPC(x30, sp, site);
}
:autibsppc imm16 is b_2131=0x79d & b_0004=31 & imm16 {
    local site:8 = inst_start - (imm16 << 2);
    AuthReturnIBPC(x30, sp, site);
}
:retabsppc imm16 is b_2131=0x2a9 & b_0004=31 & imm16 {
    local site:8 = inst_start - (imm16 << 2);
    AuthReturnIBPC(x30, sp, site);
    pc = x30; return [pc];
}
:addpt Rd_GPR64xsp,Rn_GPR64xsp,Rm_GPR64,b_1012
is b_2131=0x4d0 & b_1315=1 & Rd_GPR64xsp & Rn_GPR64xsp & Rm_GPR64 & b_1012 {
    Rd_GPR64xsp = AddPointerTag(Rn_GPR64xsp, Rm_GPR64 << b_1012);
}
'''
    for width in (32, 64):
        high = 0x400 if width == 64 else 0
        dst, src, rhs = (f'R{reg}_GPR{width}' for reg in 'dnm')
        clear = ' & Rd_GPR64' if width == 32 else ''
        result = 'zext(tmp)' if width == 32 else 'tmp'
        yield f''':abs {dst},{src}
is b_2131={high+0x2d6} & b_1620=0 & b_1015=8 & {dst} & {src}{clear} {{
    local tmp:{width//8} = {src};
    if (tmp s>= 0) goto <done>;
    tmp = -tmp;
    <done>
    Rd_GPR64 = {result};
}}
'''
        for name, op, expr in [('ctz', 6, f'popcount(({src} & -{src}) - 1)'), ('cnt', 7, f'popcount({src})')]:
            yield f''':{name} {dst},{src}
is b_2131={high+0x2d6} & b_1620=0 & b_1015={op} & {dst} & {src}{clear} {{
    Rd_GPR64 = {expr};
}}
'''
        for op, name in enumerate(('smax', 'umax', 'smin', 'umin')):
            for immediate in (False, True):
                if immediate and name.startswith('s'):
                    continue
                if immediate:
                    cond = f'b_2131={high+0x8e} & b_1820={op} & b_1015 & b_1617'
                    operand, value = 'b_1617^b_1015', f'(b_1617:{width//8} << 6) | b_1015:{width//8}'
                else:
                    cond = f'b_2131={high+0xd6} & b_1015={24+op} & {rhs}'
                    operand, value = rhs, rhs
                left, right = ('tmp', src) if name.endswith('max') else (src, 'tmp')
                compare = 's<' if name.startswith('s') else '<'
                yield f''':{name} {dst},{src},{operand}
is {cond} & {dst} & {src}{clear} {{
    local tmp:{width//8} = {value};
    if ({left} {compare} {right}) goto <take>;
    goto <done>;
    <take>
    tmp = {src};
    <done>
    Rd_GPR64 = {result};
}}
'''


def signed_loads(source):
    # LDRSB/SH into W extends the byte/halfword to 32 bits, then clears
    # X[63:32]. Ghidra 11.4.2 also zero-extends the unscaled byte to W.
    pattern = re.compile(r'(^:ld(?:rs[bh]|\^UnscPriv\^"rs[bh]") Rt_GPR32, [^\n]+\n'
                         r'is [^\n]+\n\{\n)\s*Rt_GPR64 = [zs]ext\((\*:[12] \w+)\);', re.M)
    fixed, count = pattern.subn(r'\1\tlocal signed32:4 = sext(\2);\n\tRt_GPR64 = zext(signed32);', source)
    if count != 8:
        raise ValueError(f'Unexpected AARCH64 signed load definitions ({count})')
    return fixed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ghidra', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--signed-loads', action='store_true', help='Correct Ghidra 11.4.2 signed loads to W registers')
    args = parser.parse_args()
    ghidra = args.ghidra / 'Ghidra'
    source = ghidra / 'Processors/AARCH64/data/languages'
    args.out.mkdir(parents=True)
    for path in source.iterdir():
        if path.name == 'AARCH64base.sinc' and args.signed_loads:
            with (args.out / path.name).open('x', encoding='utf-8') as output:
                output.write(signed_loads(path.read_text(encoding='utf-8')))
        elif path.is_file() and path.name not in ('AARCH64.sla', 'AARCH64.slaspec'):
            shutil.copyfile(path, args.out / path.name)
    spec = args.out / 'AARCH64.slaspec'
    with spec.open('x', encoding='utf-8') as f:
        f.write((source / spec.name).read_text(encoding='utf-8'))
        f.writelines(extension())
    subprocess.run([ghidra / 'Features/Decompiler/os/win_x86_64/sleigh.exe', spec], check=True)


if __name__ == '__main__':
    main()

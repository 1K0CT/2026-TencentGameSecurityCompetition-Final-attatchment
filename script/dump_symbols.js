"use strict";

/*
  1) .scriptload C:\\path\\dump_ptr_symbols.js
  2) dx @$scriptContents.dumpPtrSymbols("0xfffff800`12340000", "0xfffff800`12341000")

  output:
  addr: "symbol"
  - addr: where the pointer value is stored
  - symbol: the symbol name that the pointer value points to, empty if no symbol can be resolved
*/

function _resolveSymbol(ptrText)
{
    const ctl = host.namespace.Debugger.Utility.Control;
    let sym = "";

    try {
        const lines = ctl.ExecuteCommand("ln " + ptrText);
        for (let line of lines) {
            const s = ("" + line).trim();

            if (s.indexOf("No symbol matches") >= 0 || s.indexOf("Unable to read memory") >= 0) {
                return "";
            }
            const m = s.match(/\)\s+(.+?)\s+\|/);
            if (m && m[1]) {
                sym = m[1].trim();
                break;
            }
        }
    } catch (e) {
        sym = "";
    }

    return sym;
}

function dumpPtrSymbols(startExpr, endExpr)
{
    const ctl = host.namespace.Debugger.Utility.Control;

    // 让调试器自己做 64 位地址运算与 poi 读取，避免 JS 数值精度问题
    const cmd = `.for (r @$t0=${startExpr}; @$t0<${endExpr}; r @$t0=@$t0+@$ptrsize) { .printf "%p %p\\n", @$t0, poi(@$t0) }`;

    const lines = ctl.ExecuteCommand(cmd);
    for (let line of lines) {
        const s = ("" + line).trim();
        const m = s.match(/^([0-9a-fA-F`]+)\s+([0-9a-fA-F`]+)/);
        if (!m) {
            continue;
        }

        const slotAddr = m[1];
        const ptrVal = m[2];
        const sym = _resolveSymbol(ptrVal);

        host.diagnostics.debugLog(slotAddr + ': "' + sym + '"\n');
    }
}

function _getCurrentInstructionLine()
{
    const ctl = host.namespace.Debugger.Utility.Control;
    try {
        const lines = ctl.ExecuteCommand("u @rip L1");
        for (let line of lines) {
            const s = ("" + line).trim();
            if (/^[0-9a-fA-F`]+\s+/.test(s)) {
                return s;
            }
        }
    } catch (e) {
    }
    return "";
}

function _isRetInstruction(insnLine)
{
    if (!insnLine) {
        return false;
    }
    return /\bretn?\b/i.test(insnLine);
}

function _readRegisterAsPtr(regName)
{
    const ctl = host.namespace.Debugger.Utility.Control;
    try {
        const lines = ctl.ExecuteCommand('.printf "%p\\n", @' + regName);
        for (let line of lines) {
            const s = ("" + line).trim();
            const m = s.match(/([0-9a-fA-F`]+)/);
            if (m && m[1]) {
                return m[1];
            }
        }
    } catch (e) {
    }
    return "";
}

function _normalizeOffsetList(offsets)
{
    if (offsets === undefined || offsets === null) {
        return [];
    }

    if (Array.isArray(offsets)) {
        const arr = [];
        for (let i = 0; i < offsets.length; i++) {
            const s = ("" + offsets[i]).trim();
            if (s) {
                arr.push(s);
            }
        }
        return arr;
    }

    const text = ("" + offsets).trim();
    if (!text) {
        return [];
    }
    return text.split(/[\s,;]+/).filter(function (x) { return x.length > 0; });
}

function _setOneShotBpAtOffset(offText)
{
    const ctl = host.namespace.Debugger.Utility.Control;
    ctl.ExecuteCommand("bp /1 @$t0+" + offText);
}

function traceCallRegByOffsets(offsets, maxHits)
{
    const ctl = host.namespace.Debugger.Utility.Control;
    const regSet = {
        rax: true, rbx: true, rcx: true, rdx: true, rsi: true, rdi: true, rbp: true, rsp: true,
        r8: true, r9: true, r10: true, r11: true, r12: true, r13: true, r14: true, r15: true,
        eax: true, ebx: true, ecx: true, edx: true, esi: true, edi: true, ebp: true, esp: true
    };

    const offList = _normalizeOffsetList(offsets);
    if (offList.length === 0) {
        throw new Error("offset list is empty");
    }

    const hitLimit = (maxHits === undefined || maxHits === null) ? offList.length : Number(maxHits);
    if (!isFinite(hitLimit) || hitLimit <= 0) {
        throw new Error("maxHits must be a positive number");
    }

    for (let i = 0; i < offList.length; i++) {
        _setOneShotBpAtOffset(offList[i]);
    }

    let hits = 0;
    while (hits < hitLimit) {
        let gOk = true;
        try {
            ctl.ExecuteCommand("g");
        } catch (e) {
            gOk = false;
        }
        if (!gOk) {
            break;
        }

        const insnLine = _getCurrentInstructionLine();
        if (!insnLine) {
            break;
        }
        if (_isRetInstruction(insnLine)) {
            break;
        }

        const m = insnLine.match(/^([0-9a-fA-F`]+)\s+.*?\bcall\s+([a-z][a-z0-9]{1,2})\b/i);
        if (m && m[1] && m[2]) {
            const callSite = m[1];
            const regName = m[2].toLowerCase();
            if (regSet[regName]) {
                const targetPtr = _readRegisterAsPtr(regName);
                if (targetPtr) {
                    const sym = _resolveSymbol(targetPtr);
                    if (sym) {
                        host.diagnostics.debugLog(callSite + ': call {' + sym + '}\n');
                    }
                }
            }
        }

        hits += 1;
    }
}

function traceCallRegInCurrentFunction(maxSteps)
{
    const ctl = host.namespace.Debugger.Utility.Control;
    const regSet = {
        rax: true, rbx: true, rcx: true, rdx: true, rsi: true, rdi: true, rbp: true, rsp: true,
        r8: true, r9: true, r10: true, r11: true, r12: true, r13: true, r14: true, r15: true,
        eax: true, ebx: true, ecx: true, edx: true, esi: true, edi: true, ebp: true, esp: true
    };

    const stepLimit = (maxSteps === undefined || maxSteps === null) ? 2000 : Number(maxSteps);
    if (!isFinite(stepLimit) || stepLimit <= 0) {
        throw new Error("maxSteps must be a positive number");
    }

    for (let i = 0; i < stepLimit; i++) {
        let pcOk = true;
        try {
            ctl.ExecuteCommand("pc");
        } catch (e) {
            pcOk = false;
        }
        if (!pcOk) {
            break;
        }

        const insnLine = _getCurrentInstructionLine();
        if (!insnLine || _isRetInstruction(insnLine)) {
            break;
        }

        const m = insnLine.match(/^([0-9a-fA-F`]+)\s+.*?\bcall\s+([a-z][a-z0-9]{1,2})\b/i);
        if (m && m[1] && m[2]) {
            const callSite = m[1];
            const regName = m[2].toLowerCase();
            if (regSet[regName]) {
                const targetPtr = _readRegisterAsPtr(regName);
                if (targetPtr) {
                    const sym = _resolveSymbol(targetPtr);
                    if (sym) {
                        host.diagnostics.debugLog(callSite + ': call {' + sym + '}\n');
                    }
                }
            }
        }

        ctl.ExecuteCommand("p");
    }
}
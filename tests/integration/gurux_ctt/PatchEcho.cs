// Gurux.DLMS (since 9.0.2111) takes an HDLC S-frame for an echo of its own when
// the control byte equals the last one it sent, without comparing addresses.
// RR with N(R)=0 answered by RR with N(R)=0 is that case, and what T_HDLC_FRAME_P1
// and others wait for, so they time out against any station. Turn the check's
// mask from 0xF1 to 0, which no S-frame equals.
using System;
using System.IO;
using System.Linq;
using Mono.Cecil;
using Mono.Cecil.Cil;

static class PatchEcho
{
    static int Main(string[] args)
    {
        var module = ModuleDefinition.ReadModule(new MemoryStream(File.ReadAllBytes(args[0])));
        var hits = module.Types.Single(t => t.Name == "GXDLMSSettings")
            .Methods.Where(m => m.Name == "CheckFrame" && m.HasBody)
            .SelectMany(m => m.Body.Instructions)
            .Where(i => i.OpCode == OpCodes.Ldc_I4 && (int)i.Operand == 0xF1
                && i.Next.OpCode == OpCodes.And).ToList();
        Console.WriteLine("echo checks patched: " + hits.Count);
        if (hits.Count != 1) return 1;
        hits[0].Operand = 0;
        module.Write(args[0]);
        return 0;
    }
}

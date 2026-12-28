// Runs GXDLMSDirector's conformance tests without its UI.
//
//   ctt.exe HOST PORT RESULTS_DIR [dev.Property=value | set.Property=value]...
//
// dev.* are GXDLMSDevice properties, set.* are GXConformanceSettings ones;
// dots descend into nested settings (set.ExcludedHdlcTests.ExcludeTest1=true).
// Exit status is the tester's ErrorLevel: 0 clean, 1 warnings, 2 errors.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Text;
using Gurux.DLMS.Enums;
using Gurux.Net;
using GXDLMS.Common;

namespace GXDLMSDirector
{
    static class HeadlessRunner
    {
        static void Assign(object target, string path, string value)
        {
            string[] parts = path.Split('.');
            for (int i = 0; i != parts.Length; ++i)
            {
                var p = target.GetType().GetProperty(parts[i]);
                if (p == null)
                {
                    throw new ArgumentException("no property " + parts[i] + " on " + target.GetType());
                }
                if (i != parts.Length - 1)
                {
                    target = p.GetValue(target, null);
                }
                else if (p.PropertyType == typeof(byte[]) || p.Name == "Password")
                {
                    // Secrets are stored encrypted with the application's own key.
                    object secret = CryptHelper.Encrypt(value, Password.Key);
                    p.SetValue(target, secret, null);
                }
                else
                {
                    p.SetValue(target, TypeDescriptor.GetConverter(p.PropertyType).ConvertFromInvariantString(value), null);
                }
            }
        }

        [STAThread]
        static int Main(string[] args)
        {
            string results = Path.GetFullPath(args[2]);
            Directory.CreateDirectory(results);
            GXNet media = new GXNet(NetworkType.Tcp, args[0], int.Parse(args[1]));
            GXDLMSDevice dev = new GXDLMSDevice(media);
            dev.Name = "pycosem";
            dev.MediaSettings = media.Settings;
            dev.UseLogicalNameReferencing = true;
            dev.WaitTime = 2;
            dev.ResendCount = 1;
            GXConformanceSettings settings = new GXConformanceSettings();
            settings.ReReadAssociationView = true;
            for (int i = 3; i < args.Length; ++i)
            {
                int eq = args[i].IndexOf('=');
                string name = args[i].Substring(0, eq), value = args[i].Substring(eq + 1);
                Assign(name.StartsWith("dev.") ? (object)dev : settings, name.Substring(4), value);
            }
            GXConformanceTest test = new GXConformanceTest();
            test.Device = dev;
            test.Results = results;
            test.ErrorLevel = 2;
            test.OnTrace = (s, data) => Console.Write(data);
            test.OnProgress = (s, text, cur, max) => { };
            test.OnReady = s => { };
            test.OnError = (s, e) => Console.WriteLine("EXCEPTION " + e);
            GXConformanceTests.Continue = true;
            // The tests look objects up in the device, as the UI has read them.
            dev.InitializeConnection();
            dev.Objects.AddRange(dev.Comm.GetObjects());
            dev.Disconnect();
            Console.WriteLine("objects: " + dev.Objects.Count);
            var tests = new List<GXConformanceTest> { test };
            GXConformanceTests.ReadXmlMeter(new object[] { tests, settings, new List<GXConformanceTest>(tests) });
            Console.Out.Flush();
            // Timers and media threads would keep the process alive.
            Environment.Exit(test.ErrorLevel);
            return 0;
        }
    }
}

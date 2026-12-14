// Synthetic ground-truth fixture for verify_string_usage on a .NET assembly.
//
// Build:  mcs -out:probe_net.exe probe.cs
//
//   - PROBE_NET_LIVE_... is loaded by Main with ldstr  -> referenced_from_code (Probe::Main)
//   - PROBE_NET_DEAD_... is a constant that no method loads, so the compiler stores it in
//     the metadata but emits no ldstr for it        -> no_code_xrefs_detected
//   - PROBE_NET_NESTED_... is loaded in a nested class -> referenced_from_code (Probe/Inner::Run)
//   - PROBE_NET_SPECIAL_... holds characters ILSpy escapes in its IL listing (ESC, tab,
//     backslash, quote, non-ASCII), so the match depends on decoding the literal exactly.
//
// Contains NO private data; safe to commit.
public static class Probe
{
    public const string Dead = "PROBE_NET_DEAD_STRING_NO_LDSTR_0001";

    public static class Inner
    {
        public static void Run() { System.Console.WriteLine("PROBE_NET_NESTED_STRING_0001"); }
    }

    public static void Main()
    {
        System.Console.WriteLine("PROBE_NET_LIVE_STRING_LOADED_BY_LDSTR_0001");
        System.Console.WriteLine("PROBE_NET_SPECIAL_\u001b_\t_\\_\"_é_0001");
        Inner.Run();
    }
}

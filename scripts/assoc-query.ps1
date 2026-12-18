# How Windows itself resolves a file extension, for test-msi.ps1 (#52): the ProgID a double-click
# opens (AssocQueryStringW; "Unknown" when Windows has no decided handler and would ask) and the
# executables Open with recommends (SHAssocEnumHandlers). Run in a process of its own per query,
# so nothing the shell caches in one process hides a change.
#   pwsh -NoProfile -File scripts/assoc-query.ps1 .pcap
param([Parameter(Mandatory)][string]$Ext)

Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Text;
[ComImport, Guid("F04061AC-1659-4a3f-A954-775AA57FC083"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IAssocHandler { [PreserveSig] int GetName([MarshalAs(UnmanagedType.LPWStr)] out string n); }
[ComImport, Guid("973810ae-9599-4b88-9e4d-6ee98c9552da"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
public interface IEnumAssocHandlers { [PreserveSig] int Next(uint c, [Out, MarshalAs(UnmanagedType.LPArray, SizeParamIndex=0)] IAssocHandler[] h, out uint f); }
public static class Assoc {
    [DllImport("shlwapi.dll", CharSet=CharSet.Unicode)] static extern int AssocQueryStringW(int flags, int str, string assoc, string extra, StringBuilder o, ref uint n);
    [DllImport("shell32.dll", CharSet=CharSet.Unicode)] static extern int SHAssocEnumHandlers(string ext, int filter, out IEnumAssocHandlers e);
    public static string ProgId(string ext) {
        var sb = new StringBuilder(1024); uint n = 1024;
        int hr = AssocQueryStringW(0, 20 /* ASSOCSTR_PROGID */, ext, "open", sb, ref n);
        return hr == 0 ? sb.ToString() : "none";
    }
    public static string Recommended(string ext) {
        IEnumAssocHandlers e; if (SHAssocEnumHandlers(ext, 1 /* ASSOC_FILTER_RECOMMENDED */, out e) != 0) return "";
        var names = new List<string>(); var h = new IAssocHandler[1]; uint got;
        while (e.Next(1, h, out got) == 0 && got == 1) { string p; h[0].GetName(out p); names.Add(System.IO.Path.GetFileName(p).ToLowerInvariant()); }
        return string.Join(",", names);
    }
}
'@
[Assoc]::ProgId($Ext)
[Assoc]::Recommended($Ext)

using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace NetSteer.Platform.Windows;

/// <summary>SOCKADDR_INET (28바이트).</summary>
[SupportedOSPlatform("windows")]
[StructLayout(LayoutKind.Explicit, Size = 28)]
internal struct SockAddrInet
{
    [FieldOffset(0)] public ushort Family;
    [FieldOffset(2)] public ushort Port;
    [FieldOffset(4)] public uint V4Address;
    [FieldOffset(8)] public Ipv6Bytes V6Address;
    [FieldOffset(24)] public uint ScopeId;

    public static SockAddrInet From(IPAddress? address, AddressFamily family)
    {
        var s = new SockAddrInet { Family = family == AddressFamily.InterNetwork ? Native.AfInet : Native.AfInet6 };
        if (address is null)
        {
            return s;
        }

        var bytes = address.GetAddressBytes();
        if (family == AddressFamily.InterNetwork)
        {
            s.V4Address = BitConverter.ToUInt32(bytes, 0);
        }
        else
        {
            s.V6Address = Ipv6Bytes.From(bytes);
        }

        return s;
    }

    public readonly IPAddress ToAddress() => Family == Native.AfInet
        ? new IPAddress(V4Address)
        : new IPAddress(V6Address.ToArray());
}

[InlineArray(16)]
internal struct Ipv6Bytes
{
    private byte _b;

    public static Ipv6Bytes From(byte[] bytes)
    {
        var v = default(Ipv6Bytes);
        bytes.AsSpan(0, 16).CopyTo(v);
        return v;
    }

    public readonly byte[] ToArray() => ((ReadOnlySpan<byte>)this).ToArray();
}

/// <summary>MIB_IPFORWARD_ROW2 (104바이트). 필요한 칸만 이름을 붙였다.</summary>
[StructLayout(LayoutKind.Explicit, Size = 104)]
internal struct MibIpForwardRow2
{
    [FieldOffset(0)] public ulong InterfaceLuid;
    [FieldOffset(8)] public uint InterfaceIndex;
    [FieldOffset(12)] public SockAddrInet DestinationPrefix;
    [FieldOffset(40)] public byte DestinationPrefixLength;
    [FieldOffset(44)] public SockAddrInet NextHop;
    [FieldOffset(72)] public byte SitePrefixLength;
    [FieldOffset(76)] public uint ValidLifetime;
    [FieldOffset(80)] public uint PreferredLifetime;
    [FieldOffset(84)] public uint Metric;
    [FieldOffset(88)] public int Protocol;
    [FieldOffset(92)] public byte Loopback;
    [FieldOffset(93)] public byte AutoconfigureAddress;
    [FieldOffset(94)] public byte Publish;
    [FieldOffset(95)] public byte Immortal;
    [FieldOffset(96)] public uint Age;
    [FieldOffset(100)] public int Origin;
}

/// <summary>MIB_IPINTERFACE_ROW (168바이트). 메트릭에 필요한 칸만.</summary>
[StructLayout(LayoutKind.Explicit, Size = 168)]
internal struct MibIpInterfaceRow
{
    [FieldOffset(0)] public ushort Family;
    [FieldOffset(8)] public ulong InterfaceLuid;
    [FieldOffset(16)] public uint InterfaceIndex;
    [FieldOffset(44)] public byte UseAutomaticMetric;
    [FieldOffset(144)] public uint SitePrefixLength;
    [FieldOffset(148)] public uint Metric;
    [FieldOffset(156)] public byte Connected;
}

/// <summary>MIB_IPNET_ROW2 (88바이트). 게이트웨이 MAC 조회용.</summary>
[StructLayout(LayoutKind.Explicit, Size = 88)]
internal struct MibIpNetRow2
{
    [FieldOffset(0)] public SockAddrInet Address;
    [FieldOffset(28)] public uint InterfaceIndex;
    [FieldOffset(32)] public ulong InterfaceLuid;
    [FieldOffset(40)] public PhysicalAddressBytes PhysicalAddress;
    [FieldOffset(72)] public uint PhysicalAddressLength;
    [FieldOffset(76)] public int State;
}

[InlineArray(32)]
internal struct PhysicalAddressBytes
{
    private byte _b;
}

[SupportedOSPlatform("windows")]
internal static partial class Native
{
    public const ushort AfUnspec = 0;
    public const ushort AfInet = 2;
    public const ushort AfInet6 = 23;
    public const int MibIpProtoNetMgmt = 3;
    public const int ErrorNotFound = 1168;
    public const int ErrorObjectAlreadyExists = 5010;

    [LibraryImport("iphlpapi.dll")]
    public static partial uint GetIpForwardTable2(ushort family, out IntPtr table);

    [LibraryImport("iphlpapi.dll")]
    public static partial void FreeMibTable(IntPtr memory);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint GetBestRoute2(IntPtr interfaceLuid, uint interfaceIndex, IntPtr sourceAddress, in SockAddrInet destinationAddress, uint addressSortOptions, out MibIpForwardRow2 bestRoute, out SockAddrInet bestSourceAddress);

    [LibraryImport("iphlpapi.dll")]
    public static partial void InitializeIpForwardEntry(ref MibIpForwardRow2 row);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint CreateIpForwardEntry2(in MibIpForwardRow2 row);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint DeleteIpForwardEntry2(in MibIpForwardRow2 row);

    [LibraryImport("iphlpapi.dll")]
    public static partial void InitializeIpInterfaceEntry(ref MibIpInterfaceRow row);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint GetIpInterfaceEntry(ref MibIpInterfaceRow row);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint SetIpInterfaceEntry(ref MibIpInterfaceRow row);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint ConvertInterfaceGuidToLuid(in Guid guid, out ulong luid);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint ConvertInterfaceLuidToGuid(in ulong luid, out Guid guid);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint ConvertInterfaceLuidToIndex(in ulong luid, out uint index);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint GetIpNetEntry2(ref MibIpNetRow2 row);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint ResolveIpNetEntry2(ref MibIpNetRow2 row, IntPtr sourceAddress);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    public delegate void RouteChangeCallback(IntPtr callerContext, IntPtr row, int notificationType);

    [DllImport("iphlpapi.dll")]
#pragma warning disable SYSLIB1054 // 콜백 delegate를 넘기므로 DllImport를 쓴다.
    public static extern uint NotifyRouteChange2(ushort family, RouteChangeCallback callback, IntPtr callerContext, [MarshalAs(UnmanagedType.U1)] bool initialNotification, out IntPtr handle);
#pragma warning restore SYSLIB1054

    [LibraryImport("iphlpapi.dll")]
    public static partial uint CancelMibChangeNotify2(IntPtr handle);

    public static void Check(uint code, string what)
    {
        if (code != 0)
        {
            throw new Win32Exception((int)code, $"{what} 실패({code})");
        }
    }

    public static ulong LuidOf(Guid adapterId)
    {
        Check(ConvertInterfaceGuidToLuid(adapterId, out var luid), "어댑터 GUID → LUID");
        return luid;
    }

    public static ushort FamilyOf(AddressFamily family) => family == AddressFamily.InterNetwork ? AfInet : AfInet6;
}

[SupportedOSPlatform("windows")]
internal static partial class WlanNative
{
    public const int CurrentConnection = 7;
    public const int SsidLengthOffset = 520;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct InterfaceInfo
    {
        public Guid InterfaceGuid;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Description;
        public int State;
    }

    [LibraryImport("wlanapi.dll")]
    public static partial uint WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr handle);

    [LibraryImport("wlanapi.dll")]
    public static partial uint WlanCloseHandle(IntPtr handle, IntPtr reserved);

    [LibraryImport("wlanapi.dll")]
    public static partial uint WlanEnumInterfaces(IntPtr handle, IntPtr reserved, out IntPtr list);

    [LibraryImport("wlanapi.dll")]
    public static partial uint WlanQueryInterface(IntPtr handle, in Guid interfaceGuid, int opCode, IntPtr reserved, out uint dataSize, out IntPtr data, IntPtr valueType);

    [LibraryImport("wlanapi.dll")]
    public static partial void WlanFreeMemory(IntPtr memory);
}

[SupportedOSPlatform("windows")]
internal static partial class DhcpNative
{
    /// <summary>IP_ADAPTER_INDEX_MAP: ULONG Index + WCHAR Name[128].</summary>
    public const int IndexMapSize = 4 + 256;

    [LibraryImport("iphlpapi.dll")]
    public static partial uint GetInterfaceInfo(IntPtr table, ref uint size);

    [LibraryImport("iphlpapi.dll")]
    public static partial uint IpRenewAddress(IntPtr adapterIndexMap);
}

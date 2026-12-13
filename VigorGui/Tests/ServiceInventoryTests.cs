using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Xunit;

namespace VigorGui.Tests;

public sealed class ServiceInventoryTests
{
    // ENUM_SERVICE_STATUS_PROCESSW, including its native pointer alignment.
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRow
    {
        public nint Name, DisplayName;
        public uint Type, State, Controls, Win32Exit, ServiceExit, Checkpoint, WaitHint, ProcessId, Flags;
    }

    [Fact]
    public void GrowingInventoryRestartsAndPublishesOnlyTheCompleteSortedSnapshot()
    {
        var calls = 0;
        var rows = SystemActivity.ReadServices(Read);
        Assert.Equal(2, calls);
        Assert.Equal(new[] { new ServiceActivity("alpha", "Alpha service", "Paused", 73),
            new ServiceActivity("beta", "Beta service", "Running", 42) }, rows);

        int Read(nint buffer, uint capacity, out uint needed, out uint count)
        {
            calls++;
            Assert.NotEqual(0, buffer);
            Assert.Equal(calls == 1 ? 65536u : 131072u, capacity);
            needed = calls == 1 ? 65536u : 0;
            count = calls == 1 ? 1u : 2u;
            if (calls == 1)
            {
                // Windows can return a partial page with ERROR_MORE_DATA.
                // Its pointers are deliberately invalid: it must be discarded.
                Marshal.StructureToPtr(new NativeRow { ProcessId = 999 }, buffer, false);
                return 234;
            }
            var offset = 2 * Marshal.SizeOf<NativeRow>();
            WriteRow(buffer, 0, ref offset, "beta", "Beta service", 4, 42);
            WriteRow(buffer, 1, ref offset, "alpha", "Alpha service", 7, 73);
            return 0;
        }
    }

    [Theory]
    [InlineData(0, 1)] // Native access failure.
    [InlineData(1, 1)] // Growth with no additional bytes.
    [InlineData(2, 1)] // Growth exceeding the allocation budget.
    [InlineData(3, 1)] // Overflow-sized growth.
    [InlineData(4, 4)] // Continually changing inventory.
    [InlineData(5, 1)] // Row count above the inventory limit.
    [InlineData(6, 1)] // Rows do not fit in the supplied buffer.
    public void FailuresNeverPublishPartialServicesAndStayWithinTheRetryBudget(int scenario, int expectedCalls)
    {
        var calls = 0;
        var error = Record.Exception(() => SystemActivity.ReadServices(Read));
        Assert.Equal(expectedCalls, calls);
        if (scenario == 0) Assert.Equal(5, Assert.IsType<Win32Exception>(error).NativeErrorCode);
        else Assert.IsType<InvalidDataException>(error);

        int Read(nint buffer, uint capacity, out uint needed, out uint count)
        {
            calls++;
            needed = scenario switch { 1 => 0, 2 => 8 * 1024 * 1024, 3 => uint.MaxValue, _ => 2 };
            count = scenario == 5 ? 20001u : scenario == 6 ? capacity / (uint)Marshal.SizeOf<NativeRow>() + 1 : 0;
            return scenario == 0 ? 5 : scenario >= 5 ? 0 : 234;
        }
    }

    [Theory]
    [InlineData(0)] // Null pointer.
    [InlineData(1)] // Before the allocation.
    [InlineData(2)] // Inside the row structures.
    [InlineData(3)] // Past the allocation.
    [InlineData(4)] // Misaligned UTF-16.
    [InlineData(5)] // Unterminated at allocation boundary.
    [InlineData(6)] // Exceeds the bounded string length.
    [InlineData(7)] // Invalid display-name pointer after a valid name.
    public void InvalidNativeStringsAreRejectedBeforeLeavingTheAllocation(int scenario)
    {
        Assert.Throws<InvalidDataException>(() => SystemActivity.ReadServices(Read));

        int Read(nint buffer, uint capacity, out uint needed, out uint count)
        {
            needed = 0; count = 1;
            var offset = Marshal.SizeOf<NativeRow>();
            WriteRow(buffer, 0, ref offset, "alpha", "Alpha service", 4, 42);
            var pointer = scenario switch
            {
                0 => 0, 1 => buffer - 2, 2 or 7 => buffer, 3 => buffer + (int)capacity,
                4 => buffer + offset + 1, 5 => buffer + (int)capacity - 2, _ => buffer + offset
            };
            if (scenario == 5) Marshal.WriteInt16(pointer, (short)'x');
            if (scenario == 6)
                for (var index = 0; index < 4096; index++) Marshal.WriteInt16(pointer, index * 2, (short)'x');
            Marshal.WriteIntPtr(buffer, scenario == 7 ? IntPtr.Size : 0, pointer);
            return 0;
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(234)]
    public void CancellationDuringAnEmptyNativeReadCannotReturnSuccessOrStartAnotherRead(int status)
    {
        using var cancellation = new CancellationTokenSource();
        var calls = 0;
        Assert.Throws<OperationCanceledException>(() => SystemActivity.ReadServices(Read, cancellation.Token));
        Assert.Equal(1, calls);
        Assert.Throws<OperationCanceledException>(() => SystemActivity.ReadServices(Read, cancellation.Token));
        Assert.Equal(1, calls);

        int Read(nint buffer, uint capacity, out uint needed, out uint count)
        {
            calls++;
            needed = 64; count = 0;
            cancellation.Cancel();
            return status;
        }
    }

    private static void WriteRow(nint buffer, int index, ref int offset, string name, string display, uint state, uint pid)
    {
        var row = new NativeRow { Name = buffer + offset, Type = 0x10, State = state, ProcessId = pid };
        var bytes = Encoding.Unicode.GetBytes(name + '\0');
        Marshal.Copy(bytes, 0, buffer + offset, bytes.Length);
        offset += bytes.Length;
        row.DisplayName = buffer + offset;
        bytes = Encoding.Unicode.GetBytes(display + '\0');
        Marshal.Copy(bytes, 0, buffer + offset, bytes.Length);
        offset += bytes.Length;
        Marshal.StructureToPtr(row, buffer + index * Marshal.SizeOf<NativeRow>(), false);
    }
}

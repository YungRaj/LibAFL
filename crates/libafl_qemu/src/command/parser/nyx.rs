use std::sync::OnceLock;

use enum_map::EnumMap;
use libafl::{executors::ExitKind, inputs::HasTargetBytes};
use libafl_qemu_sys::GuestVirtAddr;
use libafl_targets::{EDGES_MAP_DEFAULT_SIZE};
use libc::c_uint;

use crate::{
    GuestReg, IsSnapshotManager, NyxEmulatorDriver, Qemu, QemuMemoryChunk, Regs,
    command::{
        CommandError, NativeExitKind,
        nyx::{
            AcquireCommand, GetHostConfigCommand, GetPayloadCommand, NextPayloadCommand,
            NyxCommandManager, PanicCommand, PrintfCommand, RangeSubmitCommand, ReleaseCommand,
            SetAgentConfigCommand, SubmitCR3Command, SubmitPanicCommand, UserAbortCommand,
            SetCoverageMapCommand, bindings,
        },
        parser::NativeCommandParser,
    },
    modules::{EmulatorModuleTuple, utils::filters::HasStdFiltersTuple},
    sync_exit::ExitArgs,
};

fn nyx_arg_reg() -> Regs {
    #[cfg(cpu_target = "aarch64")]
    {
        Regs::X2
    }
    #[cfg(not(cpu_target = "aarch64"))]
    {
        Regs::Rcx
    }
}

fn get_guest_string(qemu: Qemu, string_ptr_reg: Regs) -> Result<String, CommandError> {
    let str_addr = qemu.read_reg(string_ptr_reg)? as GuestVirtAddr;
    let max_len = bindings::HPRINTF_MAX_SIZE as usize;
    let mut msg = Vec::with_capacity(256);
    let mut offset = 0usize;

    while offset < max_len {
        let cur_addr = str_addr.wrapping_add(offset as GuestVirtAddr);
        let page_rem = 4096usize - ((cur_addr as usize) & 0xfff);
        let chunk_len = page_rem.min(max_len - offset);
        let mut buf = vec![0u8; chunk_len];
        qemu.read_mem(cur_addr.try_into().unwrap(), &mut buf)?;
        if let Some(nul_pos) = buf.iter().position(|&b| b == 0) {
            msg.extend_from_slice(&buf[..nul_pos]);
            return Ok(String::from_utf8_lossy(&msg).into_owned());
        }
        msg.extend_from_slice(&buf);
        offset += chunk_len;
    }

    Ok(String::from_utf8_lossy(&msg).into_owned())
}

pub static EMU_EXIT_KIND_MAP: OnceLock<EnumMap<NativeExitKind, Option<ExitKind>>> = OnceLock::new();

pub struct AcquireCommandParser;
impl<C, CM, ED, ET, I, S, SM> NativeCommandParser<C, CM, ED, ET, I, S, SM> for AcquireCommandParser
where
    I: HasTargetBytes,
{
    type OutputCommand = AcquireCommand;

    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_ACQUIRE;

    fn parse(
        _qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        Ok(AcquireCommand)
    }
}

pub struct GetPayloadCommandParser;
impl<C, ET, I, S, SM> NativeCommandParser<C, NyxCommandManager<S>, NyxEmulatorDriver, ET, I, S, SM>
    for GetPayloadCommandParser
where
    ET: EmulatorModuleTuple<I, S>,
    I: HasTargetBytes + Unpin,
    S: Unpin,
    SM: IsSnapshotManager,
{
    type OutputCommand = GetPayloadCommand;

    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_GET_PAYLOAD;

    fn parse(
        qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        let payload_addr = qemu.read_reg(nyx_arg_reg()).unwrap() as GuestVirtAddr;

        Ok(GetPayloadCommand::new(payload_addr))
    }
}

pub struct SubmitCR3CommandParser;
impl<C, ET, I, S, SM> NativeCommandParser<C, NyxCommandManager<S>, NyxEmulatorDriver, ET, I, S, SM>
    for SubmitCR3CommandParser
where
    ET: EmulatorModuleTuple<I, S> + HasStdFiltersTuple,
    I: HasTargetBytes + Unpin,
    S: Unpin,
    SM: IsSnapshotManager,
{
    type OutputCommand = SubmitCR3Command;
    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_SUBMIT_CR3;

    fn parse(
        _qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        Ok(SubmitCR3Command)
    }
}

pub struct RangeSubmitCommandParser;
impl<C, ET, I, S, SM> NativeCommandParser<C, NyxCommandManager<S>, NyxEmulatorDriver, ET, I, S, SM>
    for RangeSubmitCommandParser
where
    ET: EmulatorModuleTuple<I, S> + HasStdFiltersTuple,
    I: HasTargetBytes + Unpin,
    S: Unpin,
    SM: IsSnapshotManager,
{
    type OutputCommand = RangeSubmitCommand;
    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_RANGE_SUBMIT;

    fn parse(
        qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        let allowed_range_addr = qemu.read_reg(nyx_arg_reg())? as GuestVirtAddr;

        // # Safety
        // Range submit is represented with an array of 3 u64 in the Nyx API.
        let allowed_range: [u64; 3] = unsafe { qemu.read_mem_val(allowed_range_addr as u64)? };

        Ok(RangeSubmitCommand::new(allowed_range[0]..allowed_range[1]))
    }
}

pub struct SubmitPanicCommandParser;
impl<C, ET, I, S, SM> NativeCommandParser<C, NyxCommandManager<S>, NyxEmulatorDriver, ET, I, S, SM>
    for SubmitPanicCommandParser
where
    ET: EmulatorModuleTuple<I, S>,
    I: HasTargetBytes + Unpin,
    S: Unpin,
    SM: IsSnapshotManager,
{
    type OutputCommand = SubmitPanicCommand;
    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_SUBMIT_PANIC;

    fn parse(
        _qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        Ok(SubmitPanicCommand)
    }
}

pub struct PanicCommandParser;
impl<C, ET, I, S, SM> NativeCommandParser<C, NyxCommandManager<S>, NyxEmulatorDriver, ET, I, S, SM>
    for PanicCommandParser
where
    ET: EmulatorModuleTuple<I, S>,
    I: HasTargetBytes + Unpin,
    S: Unpin,
    SM: IsSnapshotManager,
{
    type OutputCommand = PanicCommand;
    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_PANIC;

    fn parse(
        _qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        Ok(PanicCommand)
    }
}

pub struct UserAbortCommandParser;
impl<C, ET, I, S, SM> NativeCommandParser<C, NyxCommandManager<S>, NyxEmulatorDriver, ET, I, S, SM>
    for UserAbortCommandParser
where
    ET: EmulatorModuleTuple<I, S>,
    I: HasTargetBytes + Unpin,
    S: Unpin,
    SM: IsSnapshotManager,
{
    type OutputCommand = UserAbortCommand;
    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_USER_ABORT;

    fn parse(
        qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        let msg = get_guest_string(qemu, nyx_arg_reg())?;

        Ok(UserAbortCommand::new(msg))
    }
}

pub struct NextPayloadCommandParser;
impl<C, ET, I, S, SM> NativeCommandParser<C, NyxCommandManager<S>, NyxEmulatorDriver, ET, I, S, SM>
    for NextPayloadCommandParser
where
    ET: EmulatorModuleTuple<I, S> + HasStdFiltersTuple,
    I: HasTargetBytes + Unpin,
    S: Unpin,
    SM: IsSnapshotManager,
{
    type OutputCommand = NextPayloadCommand;

    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_NEXT_PAYLOAD;

    fn parse(
        _qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        Ok(NextPayloadCommand)
    }
}

pub struct ReleaseCommandParser;
impl<C, ET, I, S, SM> NativeCommandParser<C, NyxCommandManager<S>, NyxEmulatorDriver, ET, I, S, SM>
    for ReleaseCommandParser
where
    ET: EmulatorModuleTuple<I, S>,
    I: HasTargetBytes + Unpin,
    S: Unpin,
    SM: IsSnapshotManager,
{
    type OutputCommand = ReleaseCommand;

    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_RELEASE;

    fn parse(
        _qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        Ok(ReleaseCommand)
    }
}

pub struct GetHostConfigCommandParser;
impl<C, CM, ED, ET, I, S, SM> NativeCommandParser<C, CM, ED, ET, I, S, SM>
    for GetHostConfigCommandParser
where
    I: HasTargetBytes,
{
    type OutputCommand = GetHostConfigCommand;

    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_GET_HOST_CONFIG;

    fn parse(
        qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        let host_config_addr = qemu.read_reg(nyx_arg_reg())? as GuestVirtAddr;

        Ok(GetHostConfigCommand::new(QemuMemoryChunk::virt(
            host_config_addr,
            GuestReg::try_from(size_of::<bindings::host_config_t>()).unwrap(),
            qemu.current_cpu().unwrap(),
        )))
    }
}

pub struct SetAgentConfigCommandParser;
impl<C, CM, ED, ET, I, S, SM> NativeCommandParser<C, CM, ED, ET, I, S, SM>
    for SetAgentConfigCommandParser
where
    I: HasTargetBytes,
{
    type OutputCommand = SetAgentConfigCommand;

    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_SET_AGENT_CONFIG;

    fn parse(
        qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        let agent_config_addr = qemu.read_reg(nyx_arg_reg())? as GuestVirtAddr;

        // # Safety
        // We use the C struct directly to get the agent config
        let agent_config: bindings::agent_config_t =
            unsafe { qemu.read_mem_val(agent_config_addr as u64)? };

        Ok(SetAgentConfigCommand::new(agent_config))
    }
}

pub struct PrintfCommandParser;
impl<C, CM, ED, ET, I, S, SM> NativeCommandParser<C, CM, ED, ET, I, S, SM> for PrintfCommandParser
where
    I: HasTargetBytes,
{
    type OutputCommand = PrintfCommand;

    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_PRINTF;

    fn parse(
        qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        let msg = get_guest_string(qemu, nyx_arg_reg())?;

        Ok(PrintfCommand::new(msg))
    }
}

pub struct SetCoverageMapCommandParser;
impl<C, ET, I, S, SM> NativeCommandParser<C, NyxCommandManager<S>, NyxEmulatorDriver, ET, I, S, SM>
    for SetCoverageMapCommandParser
where
    ET: EmulatorModuleTuple<I, S>,
    I: HasTargetBytes + Unpin,
    S: Unpin,
    SM: IsSnapshotManager,
{
    type OutputCommand = SetCoverageMapCommand;

    const COMMAND_ID: c_uint = bindings::HYPERCALL_KAFL_SET_COVERAGE_MAP;

    fn parse(
        qemu: Qemu,
        _arch_regs_map: &'static EnumMap<ExitArgs, Regs>,
    ) -> Result<Self::OutputCommand, CommandError> {
        let map_virt_addr = qemu.read_reg(nyx_arg_reg())? as GuestVirtAddr;
        let guest_coverage_map: [u8; EDGES_MAP_DEFAULT_SIZE] = unsafe { qemu.read_mem_val(map_virt_addr as u64)? };

        Ok(SetCoverageMapCommand::new(map_virt_addr as u64, guest_coverage_map))
    }
}

/*
 * Copyright (c) 2024 shadow3aaa@gitbub.com
 *
 * This file is part of frame-analyzer-ebpf.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_ktime_get_ns,
    macros::{map, uprobe},
    maps::RingBuf,
    programs::ProbeContext,
};

use frame_analyzer_ebpf_common::FrameSignal;
use frame_analyzer_ebpf_common::SURFACE_QUEUE_BUFFER_SYMBOLS;

#[map]
static RING_BUF: RingBuf = RingBuf::with_byte_size(0x1000, 0);

#[uprobe]
pub fn frame_analyzer_ebpf(ctx: ProbeContext) -> u32 {
    match try_frame_analyzer_ebpf(ctx, SURFACE_QUEUE_BUFFER_SYMBOLS[0].buffer_arg) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

#[uprobe]
pub fn frame_analyzer_ebpf_hook(ctx: ProbeContext) -> u32 {
    match try_frame_analyzer_ebpf(ctx, SURFACE_QUEUE_BUFFER_SYMBOLS[2].buffer_arg) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_frame_analyzer_ebpf(ctx: ProbeContext, buffer_arg: usize) -> Result<u32, u32> {
    if let Some(mut entry) = RING_BUF.reserve::<FrameSignal>(0) {
        let ktime_ns = unsafe { bpf_ktime_get_ns() };
        entry.write(FrameSignal::new(ktime_ns, ctx.arg::<usize>(buffer_arg).unwrap()));
        entry.submit(0);
    }

    Ok(0)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}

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

/// A Surface queue entrypoint and the argument containing its buffer pointer.
#[derive(Clone, Copy)]
pub struct SurfaceQueueBufferSymbol {
    pub name: &'static str,
    pub buffer_arg: usize,
}

/// Keep both frame probes on the same app-side buffer submission entry points.
pub const SURFACE_QUEUE_BUFFER_SYMBOLS: [SurfaceQueueBufferSymbol; 3] = [
    SurfaceQueueBufferSymbol {
        name: "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferi",
        buffer_arg: 0,
    },
    SurfaceQueueBufferSymbol {
        name: "_ZN7android7Surface11queueBufferEP19ANativeWindowBufferiPNS_24SurfaceQueueBufferOutputE",
        buffer_arg: 0,
    },
    // Android 17 can inline the queue implementation into the native-window hook.
    SurfaceQueueBufferSymbol {
        name: "_ZN7android7Surface16hook_queueBufferEP13ANativeWindowP19ANativeWindowBufferi",
        buffer_arg: 1,
    },
];

#[repr(C)]
pub struct FrameSignal {
    pub ktime_ns: u64,
    pub buffer: usize,
}

impl FrameSignal {
    pub const fn new(ktime_ns: u64, buffer: usize) -> Self {
        Self { ktime_ns, buffer }
    }
}

#[cfg(test)]
mod tests {
    use super::SURFACE_QUEUE_BUFFER_SYMBOLS;

    #[test]
    fn android_17_hook_has_a_distinct_buffer_argument_entrypoint() {
        assert_eq!(
            SURFACE_QUEUE_BUFFER_SYMBOLS[2].name,
            "_ZN7android7Surface16hook_queueBufferEP13ANativeWindowP19ANativeWindowBufferi"
        );
        assert_eq!(SURFACE_QUEUE_BUFFER_SYMBOLS[2].buffer_arg, 1);
        assert_eq!(SURFACE_QUEUE_BUFFER_SYMBOLS[0].buffer_arg, 0);
        assert_eq!(SURFACE_QUEUE_BUFFER_SYMBOLS[1].buffer_arg, 0);
    }
}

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
use aya::{
    Ebpf,
    maps::{MapData, RingBuf},
    programs::UProbe,
};
use frame_analyzer_ebpf_common::SURFACE_QUEUE_BUFFER_SYMBOLS;

use crate::{
    ebpf::load_bpf,
    error::{AnalyzerError, Result},
};

pub struct UprobeHandler {
    bpf: Ebpf,
}

impl Drop for UprobeHandler {
    fn drop(&mut self) {
        for name in ["frame_analyzer_ebpf", "frame_analyzer_ebpf_hook"] {
            let program: std::result::Result<&mut UProbe, _> =
                self.bpf.program_mut(name).unwrap().try_into();
            if let Ok(program) = program {
                let _ = program.unload();
            }
        }
    }
}

impl UprobeHandler {
    pub fn attach_app(pid: i32) -> Result<Self> {
        let mut bpf = load_bpf()?;

        let mut last_error = None;
        let mut loaded = [false; 2];
        let mut load_failed = [false; 2];
        for symbol in SURFACE_QUEUE_BUFFER_SYMBOLS {
            let hook = symbol.buffer_arg == 1;
            let slot = usize::from(hook);
            if load_failed[slot] {
                continue;
            }
            let program_name = if hook {
                "frame_analyzer_ebpf_hook"
            } else {
                "frame_analyzer_ebpf"
            };
            let program: &mut UProbe = bpf.program_mut(program_name).unwrap().try_into()?;
            if !loaded[slot] {
                if let Err(error) = program.load() {
                    last_error = Some(error);
                    load_failed[slot] = true;
                    continue;
                }
                loaded[slot] = true;
            }
            match program.attach(Some(symbol.name), 0, "/system/lib64/libgui.so", Some(pid)) {
                Ok(_) => return Ok(Self { bpf }),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.ok_or(AnalyzerError::AppNotFound)?.into())
    }

    pub fn ring(&mut self) -> Result<RingBuf<&mut MapData>> {
        let ring: RingBuf<&mut MapData> = RingBuf::try_from(self.bpf.map_mut("RING_BUF").unwrap())?;
        Ok(ring)
    }
}

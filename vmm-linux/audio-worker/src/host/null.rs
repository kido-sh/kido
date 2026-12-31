//! Headless zero-hardware host audio backend for CI, agent workloads, and WAV injection.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use super::{HostAudioBackend, HostAudioSourceInfo, HostInputSource, HostOutputSink};

/// Headless host audio backend that requires zero audio hardware or desktop stack.
#[derive(Default)]
pub struct NullHostBackend {
    recorded_output: Option<Arc<Mutex<Vec<f32>>>>,
    synthetic_shared_mic: Option<Arc<Mutex<VecDeque<f32>>>>,
    synthetic_sources: Vec<HostAudioSourceInfo>,
    synthetic_exclusive_mics: Arc<Mutex<HashMap<String, VecDeque<f32>>>>,
}

impl NullHostBackend {
    pub fn with_test_hooks(
        recorded_output: Arc<Mutex<Vec<f32>>>,
        synthetic_shared_mic: Arc<Mutex<VecDeque<f32>>>,
        synthetic_sources: Vec<HostAudioSourceInfo>,
        synthetic_exclusive_mics: Arc<Mutex<HashMap<String, VecDeque<f32>>>>,
    ) -> Self {
        Self {
            recorded_output: Some(recorded_output),
            synthetic_shared_mic: Some(synthetic_shared_mic),
            synthetic_sources,
            synthetic_exclusive_mics,
        }
    }
}

struct NullSink {
    recorded: Option<Arc<Mutex<Vec<f32>>>>,
}

impl HostOutputSink for NullSink {
    fn write_stereo_f32_48k(&mut self, samples: &[f32]) -> Result<(), String> {
        if let Some(ref rec) = self.recorded {
            rec.lock().unwrap().extend_from_slice(samples);
        }
        Ok(())
    }
}

struct NullSource {
    shared_queue: Option<Arc<Mutex<VecDeque<f32>>>>,
    exclusive_target: Option<String>,
    exclusive_map: Arc<Mutex<HashMap<String, VecDeque<f32>>>>,
}

impl HostInputSource for NullSource {
    fn read_stereo_f32_48k(&mut self, dst: &mut [f32]) -> Result<usize, String> {
        dst.fill(0.0);
        if let Some(ref target) = self.exclusive_target {
            let mut map = self.exclusive_map.lock().unwrap();
            if let Some(buf) = map.get_mut(target) {
                let mut filled = 0usize;
                for slot in dst.iter_mut() {
                    if let Some(s) = buf.pop_front() {
                        *slot = s;
                        filled += 1;
                    } else {
                        break;
                    }
                }
                return Ok(filled);
            }
            return Ok(0);
        }
        if let Some(ref q) = self.shared_queue {
            let mut buf = q.lock().unwrap();
            let mut filled = 0usize;
            for slot in dst.iter_mut() {
                if let Some(s) = buf.pop_front() {
                    *slot = s;
                    filled += 1;
                } else {
                    break;
                }
            }
            return Ok(filled);
        }
        Ok(0)
    }
}

impl HostAudioBackend for NullHostBackend {
    fn name(&self) -> &'static str {
        "null"
    }

    fn list_sources(&self) -> Vec<HostAudioSourceInfo> {
        if !self.synthetic_sources.is_empty() {
            return self.synthetic_sources.clone();
        }
        vec![HostAudioSourceInfo {
            id: "null:default".to_string(),
            name: "Headless Null Capture".to_string(),
            backend: "null".to_string(),
            is_default: true,
        }]
    }

    fn open_output(&self) -> Result<Box<dyn HostOutputSink>, String> {
        Ok(Box::new(NullSink {
            recorded: self.recorded_output.clone(),
        }))
    }

    fn open_exclusive_input(&self, target: &str) -> Result<Box<dyn HostInputSource>, String> {
        Ok(Box::new(NullSource {
            shared_queue: None,
            exclusive_target: Some(target.to_string()),
            exclusive_map: Arc::clone(&self.synthetic_exclusive_mics),
        }))
    }

    fn open_shared_input(
        &self,
        excluded_targets: &[String],
    ) -> Result<Box<dyn HostInputSource>, String> {
        // If all synthetic sources are exclusively claimed, shared capture is silent.
        if !self.synthetic_sources.is_empty()
            && self
                .synthetic_sources
                .iter()
                .all(|s| excluded_targets.iter().any(|ex| ex == &s.id))
        {
            return Err("all capture sources are exclusively claimed".to_string());
        }
        Ok(Box::new(NullSource {
            shared_queue: self.synthetic_shared_mic.clone(),
            exclusive_target: None,
            exclusive_map: Arc::clone(&self.synthetic_exclusive_mics),
        }))
    }
}

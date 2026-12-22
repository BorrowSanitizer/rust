use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::OnceLock;

use rustc_session::config::{Sysroot, host_tuple};
use rustc_session::filesearch;

use crate::llvm;

unsafe extern "C" {
    type LLVMPassPluginLibraryInfo;
}

type LLVMGetPassPluginInfoFn = unsafe extern "C" fn() -> LLVMPassPluginLibraryInfo;

pub(crate) struct BorSanPlugin {
    pub(crate) get_plugin_info: *mut c_void,
    // Keep the dynamic library loaded while the function pointers are used.
    _lib: libloading::Library,
}

unsafe impl Sync for BorSanPlugin {}
unsafe impl Send for BorSanPlugin {}

static BSAN_INSTANCE: OnceLock<BorSanPlugin> = OnceLock::new();

#[derive(Debug)]
pub(crate) enum BorSanPluginError {
    NotFound { err: String },
    LoadFailed { err: String },
}

impl From<libloading::Error> for BorSanPluginError {
    fn from(err: libloading::Error) -> Self {
        Self::LoadFailed { err: format!("{err:?}") }
    }
}

impl BorSanPlugin {
    pub(crate) fn get_or_init(
        sysroot: &rustc_session::config::Sysroot,
    ) -> Result<&'static Self, BorSanPluginError> {
        let wrapper = BSAN_INSTANCE.get_or_try_init(|| {
            let w = Self::call_dynamic(sysroot)?;
            Ok::<_, BorSanPluginError>(w)
        })?;
        Ok(wrapper)
    }

    pub(crate) fn get_instance() -> &'static Self {
        BSAN_INSTANCE.get().expect(
            "BorrowSanitizer plugin not initialized. Call `BorSanPlugin::get_or_init` first.",
        )
    }

    fn call_dynamic(sysroot: &rustc_session::config::Sysroot) -> Result<Self, BorSanPluginError> {
        let plugin_path = Self::get_plugin_path(sysroot)?;
        let _lib: libloading::Library = unsafe { libloading::Library::new(plugin_path)? };
        let opt_plugin_info = unsafe {
            _lib.get::<LLVMGetPassPluginInfoFn>(b"llvmGetPassPluginInfo\0")?.try_as_raw_ptr()
        };
        let Some(get_plugin_info) = opt_plugin_info else {
            return Err(BorSanPluginError::LoadFailed {
                err: format!("unable to find symbol `llvmGetPassPluginInfo`"),
            });
        };
        Ok(Self { get_plugin_info, _lib })
    }

    fn get_plugin_path(sysroot: &Sysroot) -> Result<PathBuf, BorSanPluginError> {
        let llvm_version_major = llvm::LLVMRustVersionMajor();
        let lib_name = format!("libborsan-plugin-{llvm_version_major}");
        let path_buf = sysroot
            .all_paths()
            .map(|sysroot_path| {
                filesearch::make_target_lib_path(sysroot_path, host_tuple())
                    .join("lib")
                    .with_file_name(&lib_name)
                    .with_extension(std::env::consts::DLL_EXTENSION)
            })
            .find(|f| f.exists())
            .ok_or_else(|| BorSanPluginError::NotFound {
                err: format!("failed to find the `{lib_name}` shared library in the sysroot."),
            })?;
        Ok(path_buf)
    }
}

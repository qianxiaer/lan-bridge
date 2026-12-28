use std::ffi::OsString;
use std::io::Cursor;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use image::ImageFormat;
use lan_bridge_platform_api::{
    clipboard_content_hash, BoundedQueue, ClipboardBackend, ClipboardContent, ClipboardEchoGuard,
    ClipboardUpdate, OverflowPolicy, PlatformError, PlatformResult,
};
use tokio::sync::mpsc::Sender;
use windows::core::w;
use windows::Win32::Foundation::{
    GlobalFree, BOOL, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
    GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
    RemoveClipboardFormatListener, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE, GMEM_ZEROINIT,
};
use windows::Win32::UI::Shell::{DragQueryFileW, DROPFILES, HDROP};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, PostMessageW,
    RegisterClassW, TranslateMessage, HWND_MESSAGE, MSG, WINDOW_EX_STYLE, WINDOW_STYLE,
    WM_CLIPBOARDUPDATE, WM_CLOSE, WM_DESTROY, WNDCLASSW,
};

const CF_DIB_FMT: u32 = 8;
const CF_UNICODETEXT_FMT: u32 = 13;
const CF_HDROP_FMT: u32 = 15;
/// 读取 DIB 的大小上限：超过直接跳过，避免解码超大位图耗内存
/// （同步上限是 PNG 16MB，原始 DIB 允许更大一些但不能无界）。
const MAX_DIB_BYTES: usize = 96 * 1024 * 1024;

/// 消息线程读到的原始剪贴板内容（未解码）：解码/哈希在工作线程做，
/// WM_CLIPBOARDUPDATE 处理不阻塞消息泵。
enum RawClipboard {
    Text(String),
    Dib(Vec<u8>),
    Files(Vec<PathBuf>),
}

struct ClipboardState {
    tx: Mutex<Option<Sender<ClipboardUpdate>>>,
    echo_guard: Mutex<ClipboardEchoGuard>,
    /// 本程序最近一次写入后的剪贴板序列号：相同序列号的更新是回声
    last_written_seq: AtomicU32,
    raw_queue: BoundedQueue<RawClipboard>,
    running: AtomicBool,
}

static CLIP_STATE: OnceLock<Arc<ClipboardState>> = OnceLock::new();

fn clip_state() -> &'static Arc<ClipboardState> {
    CLIP_STATE.get_or_init(|| {
        Arc::new(ClipboardState {
            tx: Mutex::new(None),
            echo_guard: Mutex::new(ClipboardEchoGuard::new()),
            last_written_seq: AtomicU32::new(0),
            raw_queue: BoundedQueue::new(8, OverflowPolicy::DropOldest),
            running: AtomicBool::new(false),
        })
    })
}

fn open_clipboard_with_retry() -> PlatformResult<()> {
    for _ in 0..5 {
        if unsafe { OpenClipboard(None) }.is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(15));
    }
    Err(PlatformError::ClipboardBusy)
}

unsafe fn read_clipboard_raw() -> Option<RawClipboard> {
    if open_clipboard_with_retry().is_err() {
        return None;
    }
    let result = if IsClipboardFormatAvailable(CF_HDROP_FMT).is_ok() {
        read_hdrop().map(RawClipboard::Files)
    } else if IsClipboardFormatAvailable(CF_UNICODETEXT_FMT).is_ok() {
        read_unicode_text().map(RawClipboard::Text)
    } else if IsClipboardFormatAvailable(CF_DIB_FMT).is_ok() {
        read_dib_bytes().map(RawClipboard::Dib)
    } else {
        None
    };
    let _ = CloseClipboard();
    result
}

unsafe fn read_hdrop() -> Option<Vec<PathBuf>> {
    let handle = GetClipboardData(CF_HDROP_FMT).ok()?;
    let hdrop = HDROP(handle.0);
    let count = DragQueryFileW(hdrop, u32::MAX, None);
    if count == 0 {
        return None;
    }
    let mut paths = Vec::with_capacity(count as usize);
    for i in 0..count {
        let len = DragQueryFileW(hdrop, i, None);
        if len == 0 {
            continue;
        }
        let mut buf = vec![0u16; len as usize + 1];
        let copied = DragQueryFileW(hdrop, i, Some(&mut buf));
        if copied > 0 {
            let os = OsString::from_wide(&buf[..copied as usize]);
            paths.push(PathBuf::from(os));
        }
    }
    if paths.is_empty() {
        None
    } else {
        Some(paths)
    }
}

unsafe fn read_unicode_text() -> Option<String> {
    let handle = GetClipboardData(CF_UNICODETEXT_FMT).ok()?;
    let hglobal = HGLOBAL(handle.0);
    let ptr = GlobalLock(hglobal) as *const u16;
    if ptr.is_null() {
        return None;
    }
    let byte_size = GlobalSize(hglobal);
    let max_units = byte_size / 2;
    let slice = std::slice::from_raw_parts(ptr, max_units);
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let text = String::from_utf16_lossy(&slice[..end]);
    let _ = GlobalUnlock(hglobal);
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

unsafe fn read_dib_bytes() -> Option<Vec<u8>> {
    let handle = GetClipboardData(CF_DIB_FMT).ok()?;
    let hglobal = HGLOBAL(handle.0);
    let size = GlobalSize(hglobal);
    if size < 40 || size > MAX_DIB_BYTES {
        return None;
    }
    let ptr = GlobalLock(hglobal) as *const u8;
    if ptr.is_null() {
        return None;
    }
    let dib = std::slice::from_raw_parts(ptr, size).to_vec();
    let _ = GlobalUnlock(hglobal);
    Some(dib)
}

/// DIB -> PNG（工作线程执行，不在消息泵/引擎线程）。
fn dib_to_png(dib: &[u8]) -> Option<Vec<u8>> {
    if dib.len() < 40 {
        return None;
    }
    // 补全 14 字节 BITMAPFILEHEADER，使 image crate 可直接按 BMP 解析
    let bi_size = u32::from_le_bytes([dib[0], dib[1], dib[2], dib[3]]);
    let bit_count = u16::from_le_bytes([dib[14], dib[15]]);
    let compression = u32::from_le_bytes([dib[16], dib[17], dib[18], dib[19]]);
    let clr_used = u32::from_le_bytes([dib[32], dib[33], dib[34], dib[35]]);

    let color_table_bytes = if clr_used > 0 {
        clr_used * 4
    } else if bit_count <= 8 {
        (1u32 << bit_count) * 4
    } else if compression == 3 /* BI_BITFIELDS */ && bi_size == 40 {
        12
    } else {
        0
    };

    let pixel_offset = 14u32 + bi_size + color_table_bytes;
    let total_size = 14u32 + dib.len() as u32;

    let mut bmp = Vec::with_capacity(total_size as usize);
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&total_size.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&pixel_offset.to_le_bytes());
    bmp.extend_from_slice(dib);

    let img = image::load_from_memory_with_format(&bmp, ImageFormat::Bmp).ok()?;
    let mut png = Vec::new();
    img.write_to(&mut Cursor::new(&mut png), ImageFormat::Png)
        .ok()?;
    Some(png)
}

/// 预分配并填充全局内存（在打开/清空剪贴板之前完成）：
/// 编码或分配失败时用户剪贴板原封不动。
unsafe fn alloc_global_bytes(data: &[u8]) -> PlatformResult<HGLOBAL> {
    let hglobal = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, data.len())
        .map_err(|e| PlatformError::System(format!("GlobalAlloc 失败: {e}")))?;
    let dst = GlobalLock(hglobal) as *mut u8;
    if dst.is_null() {
        let _ = GlobalFree(hglobal);
        return Err(PlatformError::System("GlobalLock 失败".to_string()));
    }
    std::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
    let _ = GlobalUnlock(hglobal);
    Ok(hglobal)
}

unsafe fn write_clipboard_now(content: &ClipboardContent) -> PlatformResult<()> {
    // 1) 先完成全部编码（图片 PNG 解码/BMP 编码可能失败）——
    //    失败时绝不触碰用户当前剪贴板（旧实现先 EmptyClipboard
    //    再解码，失败后用户剪贴板被清空且无内容）。
    let (fmt, bytes): (u32, Vec<u8>) = match content {
        ClipboardContent::Text(text) => {
            let mut utf16: Vec<u16> = text.encode_utf16().collect();
            utf16.push(0);
            let bytes =
                std::slice::from_raw_parts(utf16.as_ptr() as *const u8, utf16.len() * 2).to_vec();
            (CF_UNICODETEXT_FMT, bytes)
        }
        ClipboardContent::ImagePng(png_bytes) => {
            let img = image::load_from_memory_with_format(png_bytes, ImageFormat::Png)
                .map_err(|e| PlatformError::System(format!("PNG 解码失败: {e}")))?;
            let mut bmp = Vec::new();
            img.write_to(&mut Cursor::new(&mut bmp), ImageFormat::Bmp)
                .map_err(|e| PlatformError::System(format!("BMP 编码失败: {e}")))?;
            if bmp.len() <= 14 {
                return Err(PlatformError::System("生成的 BMP 数据无效".to_string()));
            }
            (CF_DIB_FMT, bmp[14..].to_vec())
        }
        ClipboardContent::Files(paths) => {
            let header = DROPFILES {
                pFiles: std::mem::size_of::<DROPFILES>() as u32,
                pt: POINT { x: 0, y: 0 },
                fNC: BOOL(0),
                fWide: BOOL(1),
            };
            let mut wide_list: Vec<u16> = Vec::new();
            for path in paths {
                wide_list.extend(path.as_os_str().encode_wide());
                wide_list.push(0);
            }
            wide_list.push(0); // 双 NUL 结尾
            let header_bytes = std::slice::from_raw_parts(
                &header as *const DROPFILES as *const u8,
                std::mem::size_of::<DROPFILES>(),
            );
            let list_bytes =
                std::slice::from_raw_parts(wide_list.as_ptr() as *const u8, wide_list.len() * 2);
            let mut buf = Vec::with_capacity(header_bytes.len() + list_bytes.len());
            buf.extend_from_slice(header_bytes);
            buf.extend_from_slice(list_bytes);
            (CF_HDROP_FMT, buf)
        }
    };

    // 2) 预分配全局内存，仍不触碰剪贴板
    let hglobal = alloc_global_bytes(&bytes)?;

    // 记录回声抑制（内容哈希，多条目+60秒窗）
    let hash = clipboard_content_hash(content);
    if let Ok(mut guard) = clip_state().echo_guard.lock() {
        guard.record_written(hash, Instant::now());
    }

    // 3) 最后才打开、清空、写入；任一步失败释放预分配内存
    if let Err(e) = open_clipboard_with_retry() {
        let _ = GlobalFree(hglobal);
        return Err(e);
    }
    let res = (|| -> PlatformResult<()> {
        EmptyClipboard().map_err(|e| PlatformError::System(format!("EmptyClipboard 失败: {e}")))?;
        SetClipboardData(fmt, HANDLE(hglobal.0))
            .map_err(|e| PlatformError::System(format!("SetClipboardData 失败: {e}")))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = GlobalFree(hglobal);
    } else {
        // 记录序列号：本程序写入触发的 WM_CLIPBOARDUPDATE 据此识别
        clip_state()
            .last_written_seq
            .store(GetClipboardSequenceNumber(), Ordering::SeqCst);
    }
    let _ = CloseClipboard();
    res
}

/// 剪贴板工作线程：DIB 解码、哈希、防回声判定、转发引擎。
fn clipboard_worker_loop() {
    let st = clip_state();
    while st.running.load(Ordering::SeqCst) {
        let Some(raw) = st.raw_queue.pop_blocking(Duration::from_millis(200)) else {
            continue;
        };
        let content = match raw {
            RawClipboard::Text(text) => ClipboardContent::Text(text),
            RawClipboard::Files(paths) => ClipboardContent::Files(paths),
            RawClipboard::Dib(dib) => match dib_to_png(&dib) {
                Some(png) => ClipboardContent::ImagePng(png),
                None => continue,
            },
        };
        let hash = clipboard_content_hash(&content);
        let is_echo = st
            .echo_guard
            .lock()
            .map(|mut guard| guard.is_echo(&hash, Instant::now()))
            .unwrap_or(false);
        if is_echo {
            continue;
        }
        let tx = {
            let guard = match st.tx.lock() {
                Ok(g) => g,
                Err(_) => continue,
            };
            guard.clone()
        };
        if let Some(tx) = tx {
            // std 线程阻塞发送：引擎侧有界通道满时背压，
            // 原始队列丢最旧保证不无限积压。
            let _ = tx.blocking_send(ClipboardUpdate { content, hash });
        }
    }
}

unsafe extern "system" fn clipboard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CLIPBOARDUPDATE => {
            // 本程序刚写入的序列号：回声直接跳过（最可靠的一层）
            let seq = GetClipboardSequenceNumber();
            if seq != 0 && seq == clip_state().last_written_seq.load(Ordering::SeqCst) {
                return LRESULT(0);
            }
            // 只读原始数据投递工作线程，不在消息泵解码/哈希
            if let Some(raw) = read_clipboard_raw() {
                let _ = clip_state().raw_queue.push(raw);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = RemoveClipboardFormatListener(hwnd);
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            windows::Win32::UI::WindowsAndMessaging::PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Windows 剪贴板监听器（`HWND_MESSAGE` + `AddClipboardFormatListener`）
pub struct WinClipboardBackend {
    hwnd_raw: Mutex<Option<isize>>,
    join_handle: Mutex<Option<JoinHandle<()>>>,
    worker_handle: Mutex<Option<JoinHandle<()>>>,
}

impl WinClipboardBackend {
    pub fn new() -> Self {
        Self {
            hwnd_raw: Mutex::new(None),
            join_handle: Mutex::new(None),
            worker_handle: Mutex::new(None),
        }
    }
}

impl Default for WinClipboardBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardBackend for WinClipboardBackend {
    fn start_watch(&mut self, tx: Sender<ClipboardUpdate>) -> PlatformResult<()> {
        if self
            .join_handle
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
        {
            return Ok(());
        }
        {
            let mut guard = clip_state()
                .tx
                .lock()
                .map_err(|_| PlatformError::System("无法锁定剪贴板通道".to_string()))?;
            *guard = Some(tx);
        }
        clip_state().raw_queue.reopen();
        clip_state().running.store(true, Ordering::SeqCst);

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<isize, String>>(1);

        let handle = thread::Builder::new()
            .name("lan-bridge-win-clipboard".to_string())
            .spawn(move || unsafe {
                let hinst = match GetModuleHandleW(None) {
                    Ok(m) => m,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("GetModuleHandleW 失败: {e}")));
                        return;
                    }
                };
                let class_name = w!("LanBridgeClipboardWindow");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(clipboard_wnd_proc),
                    hInstance: hinst.into(),
                    lpszClassName: class_name,
                    ..Default::default()
                };
                let _ = RegisterClassW(&wc);

                let hwnd = match CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    class_name,
                    w!("LanBridgeClipboard"),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    None,
                    hinst,
                    None,
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        let _ = ready_tx.send(Err(format!("创建隐藏剪贴板窗口失败: {e}")));
                        return;
                    }
                };

                if let Err(e) = AddClipboardFormatListener(hwnd) {
                    let _ = DestroyWindow(hwnd);
                    let _ = ready_tx.send(Err(format!("AddClipboardFormatListener 失败: {e}")));
                    return;
                }

                let _ = ready_tx.send(Ok(hwnd.0 as isize));

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            })
            .map_err(|e| PlatformError::System(format!("启动剪贴板监听线程失败: {e}")))?;

        match ready_rx.recv() {
            Ok(Ok(raw)) => {
                if let Ok(mut guard) = self.hwnd_raw.lock() {
                    *guard = Some(raw);
                }
                if let Ok(mut guard) = self.join_handle.lock() {
                    *guard = Some(handle);
                }
                let worker = thread::Builder::new()
                    .name("lan-bridge-clipboard-worker".to_string())
                    .spawn(clipboard_worker_loop)
                    .map_err(|e| PlatformError::System(format!("启动剪贴板工作线程失败: {e}")))?;
                if let Ok(mut guard) = self.worker_handle.lock() {
                    *guard = Some(worker);
                }
                Ok(())
            }
            Ok(Err(msg)) => {
                clip_state().running.store(false, Ordering::SeqCst);
                let _ = handle.join();
                Err(PlatformError::System(msg))
            }
            Err(_) => {
                clip_state().running.store(false, Ordering::SeqCst);
                let _ = handle.join();
                Err(PlatformError::System("剪贴板线程启动意外中止".to_string()))
            }
        }
    }

    fn write(&self, content: &ClipboardContent) -> PlatformResult<()> {
        unsafe { write_clipboard_now(content) }
    }

    fn stop(&self) {
        clip_state().running.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = self.hwnd_raw.lock() {
            if let Some(raw) = guard.take() {
                unsafe {
                    let hwnd = HWND(raw as *mut _);
                    let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
                }
            }
        }
        clip_state().raw_queue.close();
        if let Ok(mut guard) = self.worker_handle.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        if let Ok(mut guard) = self.join_handle.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        if let Ok(mut guard) = clip_state().tx.lock() {
            *guard = None;
        }
    }
}

impl Drop for WinClipboardBackend {
    fn drop(&mut self) {
        self.stop();
    }
}

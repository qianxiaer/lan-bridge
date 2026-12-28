//! 有界队列：全链路 channel 的统一底座。
//!
//! tokio mpsc 无法「丢最旧保最新」，输入事件积压时只能丢新事件
//! （KeyUp 被丢 = 卡键）。本队列支持两种溢出策略：
//! - `DropOldest`：满时淘汰最旧元素（输入/剪贴板/UI 事件，保最新）；
//! - `Reject`：满时拒绝新元素并交还调用方（控制消息，调用方决定
//!   断开会话而不是静默丢失）。
//! 还支持按谓词淘汰（出站控制队列只淘汰可丢的输入事件，控制消息永不淘汰）。
//!
//! 生产者可来自任意线程（钩子回调只做一次短临界区 push）；
//! 消费者可阻塞等待（std 线程）或异步等待（tokio 任务）。

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverflowPolicy {
    DropOldest,
    Reject,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PushOutcome<T> {
    Queued,
    /// 队列满，淘汰了最旧（或最旧可丢）元素后入队
    EvictedOldest(T),
    /// 队列满且无可淘汰元素，新元素被拒绝并交还
    Rejected(T),
    /// 队列已关闭，新元素被拒绝并交还
    Closed(T),
}

struct Inner<T> {
    items: VecDeque<T>,
    closed: bool,
}

pub struct BoundedQueue<T> {
    inner: Mutex<Inner<T>>,
    condvar: Condvar,
    notify: Notify,
    space_notify: Notify,
    capacity: usize,
    policy: OverflowPolicy,
}

impl<T> BoundedQueue<T> {
    pub fn new(capacity: usize, policy: OverflowPolicy) -> Self {
        Self {
            inner: Mutex::new(Inner {
                items: VecDeque::with_capacity(capacity.max(1)),
                closed: false,
            }),
            condvar: Condvar::new(),
            notify: Notify::new(),
            space_notify: Notify::new(),
            capacity: capacity.max(1),
            policy,
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.items.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().map(|g| g.closed).unwrap_or(true)
    }

    fn wake(&self) {
        self.condvar.notify_all();
        self.notify.notify_waiters();
    }

    fn wake_space(&self) {
        self.space_notify.notify_waiters();
    }

    /// 按队列策略入队。临界区只做 VecDeque 操作，不做 IO/回调，
    /// 钩子回调里调用也足够短。
    pub fn push(&self, item: T) -> PushOutcome<T> {
        let outcome = {
            let Ok(mut guard) = self.inner.lock() else {
                return PushOutcome::Closed(item);
            };
            if guard.closed {
                return PushOutcome::Closed(item);
            }
            if guard.items.len() < self.capacity {
                guard.items.push_back(item);
                PushOutcome::Queued
            } else {
                match self.policy {
                    OverflowPolicy::DropOldest => {
                        let evicted = guard.items.pop_front();
                        guard.items.push_back(item);
                        match evicted {
                            Some(old) => PushOutcome::EvictedOldest(old),
                            None => PushOutcome::Queued,
                        }
                    }
                    OverflowPolicy::Reject => return PushOutcome::Rejected(item),
                }
            }
        };
        self.wake();
        outcome
    }

    /// 满时淘汰最旧的「可丢」元素（谓词为 true）；无可丢元素则拒绝新元素。
    /// 出站控制队列用：输入事件可丢，控制消息永不被淘汰、也永不静默丢失
    /// （拒绝时调用方应断开会话）。
    pub fn push_evicting<F: Fn(&T) -> bool>(&self, item: T, is_droppable: F) -> PushOutcome<T> {
        let outcome = {
            let Ok(mut guard) = self.inner.lock() else {
                return PushOutcome::Closed(item);
            };
            if guard.closed {
                return PushOutcome::Closed(item);
            }
            if guard.items.len() < self.capacity {
                guard.items.push_back(item);
                PushOutcome::Queued
            } else if let Some(pos) = guard.items.iter().position(|x| is_droppable(x)) {
                let evicted = guard.items.remove(pos);
                guard.items.push_back(item);
                match evicted {
                    Some(old) => PushOutcome::EvictedOldest(old),
                    None => PushOutcome::Queued,
                }
            } else {
                return PushOutcome::Rejected(item);
            }
        };
        self.wake();
        outcome
    }

    /// 非阻塞取一个。
    pub fn try_pop(&self) -> Option<T> {
        let item = self.inner.lock().ok()?.items.pop_front();
        if item.is_some() {
            self.wake_space();
        }
        item
    }

    /// 异步等待入队：满且无可淘汰元素时等待消费者腾位（控制消息
    /// 不丢弃，背压传导给生产者）；队列关闭返回 Closed。
    /// `is_droppable` 谓词同 push_evicting。
    pub async fn push_wait<F: Fn(&T) -> bool>(
        &self,
        mut item: T,
        is_droppable: F,
    ) -> PushOutcome<T> {
        loop {
            let notified = self.space_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.push_evicting(item, &is_droppable) {
                PushOutcome::Rejected(returned) => {
                    item = returned;
                }
                outcome => return outcome,
            }
            if self.is_closed() {
                return PushOutcome::Closed(item);
            }
            notified.await;
        }
    }

    /// 带超时的等待入队；超时返回 Rejected(item) 交还调用方处置
    /// （如断开会话），不无限阻塞生产者。
    pub async fn push_wait_timeout<F: Fn(&T) -> bool>(
        &self,
        mut item: T,
        is_droppable: F,
        timeout: Duration,
    ) -> PushOutcome<T> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.space_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.push_evicting(item, &is_droppable) {
                PushOutcome::Rejected(returned) => {
                    item = returned;
                }
                outcome => return outcome,
            }
            if self.is_closed() {
                return PushOutcome::Closed(item);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return PushOutcome::Rejected(item);
            }
        }
    }

    /// 非阻塞批量取（最多 max 个），写任务合并发送用。
    pub fn drain_batch(&self, max: usize) -> Vec<T> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        let n = guard.items.len().min(max);
        let batch: Vec<T> = guard.items.drain(..n).collect();
        drop(guard);
        if !batch.is_empty() {
            self.wake_space();
        }
        batch
    }

    /// 阻塞等待一个元素（std 线程消费者）；超时或关闭且空返回 None。
    pub fn pop_blocking(&self, timeout: Duration) -> Option<T> {
        let deadline = Instant::now() + timeout;
        let mut guard = self.inner.lock().ok()?;
        loop {
            if let Some(item) = guard.items.pop_front() {
                drop(guard);
                self.wake_space();
                return Some(item);
            }
            if guard.closed {
                return None;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let (g, _) = self.condvar.wait_timeout(guard, remaining).ok()?;
            guard = g;
        }
    }

    /// 异步等待一个元素（tokio 任务消费者）；关闭且空返回 None。
    pub async fn pop_async(&self) -> Option<T> {
        loop {
            // 先登记 Notify 再查队列，避免 push 发生在检查与等待之间丢唤醒
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let guard = self.inner.lock().ok()?;
                if !guard.items.is_empty() || guard.closed {
                    drop(guard);
                    if let Some(item) = self.try_pop() {
                        return Some(item);
                    }
                    if self.is_closed() && self.is_empty() {
                        return None;
                    }
                    continue;
                }
            }
            notified.await;
        }
    }

    /// 关闭队列：后续 push 被拒绝，消费者取空后返回 None。
    pub fn close(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.closed = true;
        }
        self.wake();
        self.wake_space();
    }

    /// 重新打开已关闭的队列（静态队列 stop 后同进程再 start 用）：
    /// 清空残留元素并恢复接收。
    pub fn reopen(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.closed = false;
            guard.items.clear();
        }
        self.wake_space();
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.items.clear();
        }
        self.wake_space();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_oldest_keeps_latest() {
        let q = BoundedQueue::new(3, OverflowPolicy::DropOldest);
        assert_eq!(q.push(1), PushOutcome::Queued);
        assert_eq!(q.push(2), PushOutcome::Queued);
        assert_eq!(q.push(3), PushOutcome::Queued);
        // 满后丢最旧保最新
        assert_eq!(q.push(4), PushOutcome::EvictedOldest(1));
        assert_eq!(q.push(5), PushOutcome::EvictedOldest(2));
        assert_eq!(q.drain_batch(10), vec![3, 4, 5]);
    }

    #[test]
    fn reject_policy_returns_item_when_full() {
        let q = BoundedQueue::new(2, OverflowPolicy::Reject);
        assert_eq!(q.push("a"), PushOutcome::Queued);
        assert_eq!(q.push("b"), PushOutcome::Queued);
        assert_eq!(q.push("c"), PushOutcome::Rejected("c"));
        assert_eq!(q.try_pop(), Some("a"));
        assert_eq!(q.push("c"), PushOutcome::Queued);
    }

    #[test]
    fn evicting_only_drops_droppable() {
        // 模拟出站队列：偶数=可丢输入，奇数=控制消息
        let q = BoundedQueue::new(3, OverflowPolicy::Reject);
        q.push(1); // 控制
        q.push(2); // 输入
        q.push(3); // 控制
                   // 新控制消息入队：淘汰最旧输入 2，控制消息不丢
        assert_eq!(
            q.push_evicting(5, |x| x % 2 == 0),
            PushOutcome::EvictedOldest(2)
        );
        assert_eq!(q.drain_batch(10), vec![1, 3, 5]);
        // 队列全是控制消息时拒绝新元素（调用方断开，不静默丢）
        let q2 = BoundedQueue::new(2, OverflowPolicy::Reject);
        q2.push(1);
        q2.push(3);
        assert_eq!(
            q2.push_evicting(5, |x| x % 2 == 0),
            PushOutcome::Rejected(5)
        );
    }

    #[test]
    fn closed_queue_rejects_and_drains() {
        let q = BoundedQueue::new(4, OverflowPolicy::DropOldest);
        q.push(1);
        q.close();
        assert_eq!(q.push(2), PushOutcome::Closed(2));
        assert_eq!(q.pop_blocking(Duration::from_millis(10)), Some(1));
        assert_eq!(q.pop_blocking(Duration::from_millis(10)), None);
    }

    #[tokio::test]
    async fn pop_async_wakes_on_push_and_close() {
        let q = std::sync::Arc::new(BoundedQueue::new(4, OverflowPolicy::DropOldest));
        let q2 = q.clone();
        let handle = tokio::spawn(async move { q2.pop_async().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        q.push(42);
        assert_eq!(handle.await.unwrap(), Some(42));
        q.close();
        assert_eq!(q.pop_async().await, None);
    }

    #[tokio::test]
    async fn push_wait_backpressures_instead_of_dropping_control() {
        let q = std::sync::Arc::new(BoundedQueue::new(2, OverflowPolicy::Reject));
        q.push(1);
        q.push(3);
        // 队列满且无可丢元素：push_wait 等待而不是丢弃
        let q2 = q.clone();
        let handle = tokio::spawn(async move { q2.push_wait(5, |x: &i32| x % 2 == 0).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!handle.is_finished());
        assert_eq!(q.try_pop(), Some(1));
        assert_eq!(handle.await.unwrap(), PushOutcome::Queued);
        assert_eq!(q.drain_batch(10), vec![3, 5]);
        // 超时交还元素
        let q3 = BoundedQueue::new(1, OverflowPolicy::Reject);
        q3.push(1);
        assert_eq!(
            q3.push_wait_timeout(2, |_| false, Duration::from_millis(30))
                .await,
            PushOutcome::Rejected(2)
        );
    }
}

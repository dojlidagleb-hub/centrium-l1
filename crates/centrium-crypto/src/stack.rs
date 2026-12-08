#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::cell::Cell;
use std::sync::{Arc, Mutex, OnceLock, mpsc};

use crate::error::CryptoError;

/// Minimum dedicated stack size for ML-DSA-65 and SLH-DSA operations (4 MiB >= 2 MiB).
pub const PQ_WORKER_STACK_SIZE: usize = 4 * 1024 * 1024;

type Job = Box<dyn FnOnce() + Send + 'static>;

struct PqWorkerPool {
    tx: mpsc::Sender<Job>,
}

impl PqWorkerPool {
    fn start() -> Result<Self, CryptoError> {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(1, 4);
        let (tx, rx) = mpsc::channel::<Job>();
        let shared_rx = Arc::new(Mutex::new(rx));

        for idx in 0..workers {
            let rx_clone = Arc::clone(&shared_rx);
            std::thread::Builder::new()
                .name(format!("centrium-pq-{idx}"))
                .stack_size(PQ_WORKER_STACK_SIZE)
                .spawn(move || {
                    IN_PQ_WORKER.with(|flag| flag.set(true));
                    loop {
                        let job = {
                            let Ok(guard) = rx_clone.lock() else {
                                break;
                            };
                            match guard.recv() {
                                Ok(job) => job,
                                Err(_) => break,
                            }
                        };
                        job();
                    }
                })
                .map_err(|_| CryptoError::WorkerFailure)?;
        }

        Ok(Self { tx })
    }
}

thread_local! {
    static IN_PQ_WORKER: Cell<bool> = const { Cell::new(false) };
}

static PQ_POOL: OnceLock<Result<PqWorkerPool, CryptoError>> = OnceLock::new();

/// Executes a post-quantum cryptographic closure on a dedicated >= 2 MiB stack thread.
pub(crate) fn run_on_pq_stack<T, F>(f: F) -> Result<T, CryptoError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    if IN_PQ_WORKER.with(Cell::get) {
        return Ok(f());
    }

    let pool = PQ_POOL
        .get_or_init(PqWorkerPool::start)
        .as_ref()
        .map_err(|err| err.clone())?;
    let (resp_tx, resp_rx) = mpsc::sync_channel(1);
    let job: Job = Box::new(move || {
        let _ = resp_tx.send(f());
    });
    pool.tx.send(job).map_err(|_| CryptoError::WorkerFailure)?;
    resp_rx.recv().map_err(|_| CryptoError::WorkerFailure)
}

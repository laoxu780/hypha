# 性能基准

在 Apple M6、macOS 27.3.1、Rust 1.100.0 上对比。基线取 `laoxu780/dev` 完成重连改动、开始性能优化之前的工作区快照。优化版本使用仓库的 Thin LTO 和单代码生成单元设置。下表保留首轮优化实测，Noise 和 MockTUN 各交替运行三轮并取中位数。50 节点测试在每个版本先预热 30 秒，再连续计数 60 秒。

| 测量项 | 优化前 | 优化后 | 变化 |
| --- | ---: | ---: | ---: |
| Noise 单向加密并解密 | 3.62 Gbit/s | 3.62 Gbit/s | 基本持平 |
| Noise 全双工加密并解密 | 2.89 Gbit/s | 6.27 Gbit/s | 2.17 倍 |
| MockTUN 直连吞吐 | 2.63 Gbit/s | 2.35 Gbit/s | −10.6% |
| MockTUN 单跳中继转发 | 196,665 包/s | 198,757 包/s | +1.1% |
| 50 节点星形拓扑控制流量 | 314,607 B/s | 83,493 B/s | −73.5% |

Noise 每方向传输 200,000 个 1,280 字节数据包，全双工使用两个线程经同一对会话传输。MockTUN 测试向同一方向传输 150,000 个 1,280 字节 IPv4 包，包含模拟传输队列、收发调度和内容校验。中继一栏只计经中继且完成交付的包。控制流量使用固定星形拓扑，通过模拟传输统计发送的 Hypha 协议字节数，包含消息头。结果反映这组仿真环境的表现。

| 50 节点控制消息 | 优化前 60 秒字节数 | 优化后 60 秒字节数 |
| --- | ---: | ---: |
| Gossip（包括全量和按需响应） | 15,043,706 | 1,970,177 |
| GossipDigest | 1,270,080 | 1,270,080 |
| GossipFetch | 151,850 | 42,464 |
| NodeInfo | 1,391,600 | 848,592 |
| NatReport | 1,019,200 | 878,280 |

## 直连吞吐回归修复

将路由读取从 Tokio 读锁换成原子快照后，数据面少了原先在获取读锁时扣减的协作式调度预算。在 MockTUN 和模拟传输的队列持续有数据时，收发任务因此能连续处理更多包才让出执行权。对照实验中，切换 LTO、换回旧 ACL、恢复逐包分配均未稳定恢复直连吞吐。补回预算后吞吐恢复。修复用 `tokio::task::consume_budget()` 对 TUN 发包、入站分发以及进一步的解密或转发分别计费。预算用尽才让出执行权，路由读取继续使用原子快照。

使用相同机器、Rust 版本、测试源文件和各版本的 release 设置，预先构建三个版本。每轮依次运行三个版本，每轮轮换起始版本，共七轮。下表为每组的中位数。

| MockTUN 项目 | 优化前基线 | 首轮优化版复测 | 修复后 | 较首轮优化版复测 | 较优化前基线 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 直连 | 254,370 包/s | 230,363 包/s | 257,408 包/s | +11.7% | +1.2% |
| 单跳中继 | 201,273 包/s | 198,259 包/s | 214,834 包/s | +8.4% | +6.7% |

直连中位数为 2.60 → 2.36 → 2.64 Gbit/s。七轮中修复版的直连范围为 247,404–266,458 包/s，首轮优化版复测为 229,703–234,954 包/s。历史表中的 −10.6% 是首轮三次测量的结果，本次配对复测复现了同方向的 −9.4%。

50 节点收敛检查也通过。附带的一组 60 秒采样中，首轮优化版测得 93,494 B/s，修复版为 128,643 B/s，较该次对照高 37.6%，较最初记录的优化前基线低 59.1%。该测试受模拟运行时调度和实际探测 RTT 影响，这组采样仅记录观察值。直连结论采用上面的七轮配对数据。

## 复现

```sh
cargo test --locked --release -p hypha-crypto --test throughput -- --ignored --nocapture
cargo test --locked --release -p hypha-node --test performance -- --ignored --nocapture --test-threads=1
```

只复测直连和单跳中继时，可先加 `--no-run` 编译各版本，再运行下面的命令。每轮按「基线、首轮优化版、修复版」轮换起始版本，按输出中的 `delivered packets/s` 计算中位数。

```sh
cargo test --locked --release -p hypha-node --test performance mock_tun_throughput -- --ignored --nocapture --test-threads=1
```

对比旧版本时，在性能改动前的快照上复制两个测试源文件，保留旧快照的 Cargo release 设置。MockTUN 测试文件可直接运行。Noise 的旧 API 需要把测试中的 `EncryptIntoOutcome` 换成 `EncryptOutcome`，并将测试中的 `transfer` 换成下面的实现。每次只运行一组基准，分别记录输出。

```rust
fn transfer(tx: &SessionManager, rx: &SessionManager, src: u32, dst: u32, key: &[u8; 32]) {
    let payload = [0x5a; PAYLOAD];
    for _ in 0..PACKETS {
        let (session, ciphertext) = match tx.encrypt_or_queue(dst, key, black_box(&payload)).unwrap() {
            EncryptOutcome::Encrypted { session_id, ciphertext } => (session_id, ciphertext),
            _ => panic!("expected active session"),
        };
        let plain = rx.decrypt(src, session, &ciphertext).unwrap();
        assert_eq!(black_box(plain.as_slice()), &payload);
    }
}
```

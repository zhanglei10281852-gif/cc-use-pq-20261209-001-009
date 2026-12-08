# 密径

密径为密码库迁移演练提供离线执行证据。它读取已获授权的自建程序产生的标记和对应 ELF 文件，按探针发生时的映射判定实际执行路径。报告按业务阶段区分通过、违反约定和证据不足，可回查原始记录，也可比较使用同一覆盖规则的两次演练。

## 运行

锁定 Node.js 22.23.4 和 npm 10.9.9。生产工具只使用 Node.js 标准库。原生演练使用 Linux x86-64、GCC 12.2.0、OpenSSL 3.0.22 和 binutils 2.40。两种提供方执行的是 SHA-256 和 SHA-512，分别用作旧路径与候选路径的演练标记。

    npm test
    npm run build
    npm run acceptance
    node src/cli.js --help

assemble 将执行标记、对应 ELF 与覆盖规则组装为可移动目录。输出目录由命令新建，父目录须已存在。analyze 复核材料并归档报告。show 读取报告和摘要。compare 按报告中的角色与阶段说明变化。explain 携带原始材料复核归档并查询指定的事件序号，最多同时查看连续 128 条记录。

## 接口

执行标记清单包含 schema（固定为 1）、run、markers、images、policy。markers 是同目录内的标记文件相对路径，每个 images 元素有 alias、role、path。alias 用于连接运行记录，role 用于覆盖规则，例如候选密码库，同一角色可有多个不同构建。所有相对路径使用斜杠且需位于清单目录内。

标记文件为 UTF-8 制表符文本，第一行为 CIPHER-MARKERS 和版本 1，最后一行为 COMPLETE 和事件数。事件先列名称、单调纳秒时钟、进程号，然后列以下字段。地址、偏移和时钟以无前缀的小写十六进制文本表示，进程号、线程号和丢失数量用十进制。

| 事件 | 自定义字段 |
| --- | --- |
| OPEN | 进程角色 |
| EXIT | 无 |
| MAP | 映射编号、起址、终址、文件偏移、执行件别名，匿名映射用 - |
| UNMAP | 映射编号 |
| RESET | 现有可执行映射的完整快照，每五列一组 |
| ENTER | 线程号、业务阶段、阶段实例 |
| LEAVE | 线程号、阶段实例 |
| PROBE | 线程号、探针地址 |
| LOSS | 丢失范围 maps、probes 或 both，以及丢失数量 |

另可直接提交规范化材料。manifest.json 的字段为 schema、trace、artifacts、policy。artifacts 元素包含 ELF 的 identity（内部 GNU build ID）、role、path 和 sha256。trace 是 NDJSON，首行为 kind=header、version=1、run、machine=x86_64、clock=monotonic-ns、pageSize=4096。文件以包含 kind=seal、events、sha256 的末行封存，其中摘要覆盖其前所有原始字节和换行。中间事件有 kind、seq、ns、pid，序号从 1 连续递增，时钟非递减。事件名称和额外字段如下。

| kind | 额外字段 |
| --- | --- |
| process-open / process-close | process / 无 |
| map / unmap | map 对象 / id |
| map-reset | maps 数组 |
| phase-enter / phase-leave | tid、phase、episode / tid、episode |
| probe | tid、pc |
| loss | scope、lost |

map 的字段按编号、范围、文件偏移、构建身份分别为 id、start、end、offset、image。起址包含、终址排除。image 缺失时使用 null。映射按 4 KiB 对齐。进程编号须先关闭才能在同一采集中复用。每个线程同一时刻运行一个业务阶段，阶段实例在一个进程实例中唯一。出现 maps 或 both 丢失后，映射状态需要 RESET 才能恢复可信。丢失发生时打开的受审计阶段保留证据缺口。封存记录可以验证材料字节完整性，来源信任由接收方另行核验。

policy 包含规则 id 和 stages 阶段列表。每项按 process、phase 确定生效范围。episodes 是最低完整阶段次数，minimum 是每次阶段中预期路径的最低命中数。required、forbidden、context 分别列出预期、受限、背景路径，每条包含 role 和 symbol。一个探针即使落在多个同类符号的公共地址，也只计一次命中。不同规则类别的重叠符号无法单独证明某个路径。受限路径的确证可以支持违规结论，其他缺口会保留在同一结论中。采集达到约定覆盖前，缺失证据保持待核。范围外探针单独计数。

报告保留各类探针计数、每个阶段实例每类至多 20 条定位证据，以及该阶段观察到的符号集合。归档编号在归档目录中唯一，重复提交同一报告返回已有摘要，提交其他内容需要新演练编号。归档目录所在文件系统需支持同目录硬链接及普通文件同步。compare 要求规则摘要和采集架构一致，对证据不足的变化保留待核状态。explain 要求报告与重读出的采集、执行件和规则完全一致，可查看样本证据之外的记录。

输入为单机单时钟。ELF 解析支持带 GNU build ID 的小端 x86-64 ELF64，使用可执行程序段和本地符号表，不装载待分析的文件。采集文件上限 16 MiB 和 75,000 条事件，执行件单文件上限 32 MiB，单次演练执行件总计上限 96 MiB。归属结论仅涵盖输入中实际记录的阶段和探针。

import SwiftUI

struct ModulesView: View {
    let store: BridgeStore

    var body: some View {
        PanelPage(title: "工具模块", hint: "模块变更会通知当前客户端。若工具列表没有刷新，请重连 MCP。") {
            Panel(title: "通用核心模块", symbol: "square.grid.2x2") {
                HStack {
                    Text("14 个工具").font(.title3.weight(.medium))
                    Spacer()
                    Tag(text: "常驻", color: .green)
                }
                Text("7 个只读工具用于浏览、搜索、读取文件、查看 Git 和轮询会话。")
                Text("7 个写入与执行工具用于改动文件、应用补丁、回滚、启动和控制终端。")
                Text("审批方式由 MCP 客户端决定。").font(.callout).foregroundStyle(.secondary)
            }
            Panel(title: "3D / DCC 扩展模块", symbol: "cube") {
                Toggle(isOn: Binding(get: { store.dccEnabled }, set: { value in
                    store.perform(.dccModule(value), "模块已更新，已启用的连接会自动检测变化")
                })) {
                    Text("6 个工具").font(.title3.weight(.medium))
                }.toggleStyle(.switch)
                Text("用 Blender 检查资产、渲染预览和拼图，或连接本机 Blender 与 Unreal 编辑器。")
                Text("开启后，可在“会话与引擎”安装伴侣插件。热连执行会在编辑器主线程运行 Python。")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}

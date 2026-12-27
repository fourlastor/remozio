import RemozioCore

@main
struct FrontendMain {
    static func main() {
        CommandFrontendMain.run(count: CommandLine.argc, vector: CommandLine.unsafeArgv).finish()
    }
}

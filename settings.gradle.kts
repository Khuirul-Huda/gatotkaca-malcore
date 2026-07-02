rootProject.name = "unidbg-malcore"
includeBuild("../liteapkparser") {
    dependencySubstitution {
        substitute(module("id.my.khuirulhuda.lib:liteapkparser:1.0.0")).using(project(":"))
    }
}

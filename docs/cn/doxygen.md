# API 文档

> *注意：本文档使用 Google Gemini Neon Extra 自动翻译。*

构建开发者文档需要：

* cmake
* doxygen
* mkdocs

`docs/CMakeLists.txt` 还会使用 doxybook2。如果尚未安装 `doxybook2`，CMake 会在配置阶段下载 v1.4.0 的 Linux amd64 构建版本，因此该步骤需要网络连接。

在 Debian 上安装软件包：

    $ sudo apt install make cmake doxygen mkdocs

请在源码外目录（out-of-source）构建文档。由于仍需配置项目库，[install.md](install.md) 中的常规构建依赖同样适用：

    $ cmake -B build-docs -S .
    $ cmake --build build-docs --target doc

从构建目录在 http://127.0.0.1:8000/ 启动本地预览站点：

    $ python3 -m http.server -d build-docs/docs/html

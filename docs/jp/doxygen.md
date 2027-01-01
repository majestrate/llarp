# API ドキュメント

> *注: このドキュメントは Google Gemini Neon Extra を使用して自動翻訳されています。*

開発者向けドキュメントのビルドには以下が必要です:

* cmake
* doxygen
* mkdocs

`docs/CMakeLists.txt` は doxybook2 も使用します。`doxybook2` が未インストールの場合、CMake は構成時に v1.4.0 の Linux amd64 ビルドをダウンロードするため、このステップにはネットワーク接続が必要です。

Debian でパッケージをインストール:

    $ sudo apt install make cmake doxygen mkdocs

ソース外ディレクトリ（out-of-source）でドキュメントをビルドしてください。ライブラリの構成も引き続き必要なため、[install.md](install.md) の通常のビルド依存関係が適用されます:

    $ cmake -B build-docs -S .
    $ cmake --build build-docs --target doc

ビルドディレクトリから http://127.0.0.1:8000/ で生成サイトを配信します:

    $ python3 -m http.server -d build-docs/docs/html

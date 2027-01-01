# LLARP プロジェクト構造

> *注: このドキュメントは Google Gemini Neon Extra を使用して自動翻訳されています。*

現在のコード構造の全体マップです。

## トップレベル構成

* `/daemon`: `llarpd` 実行バイナリ
* `/include`: 公開および半内部ヘッダ（`llarp.hpp`）
* `/llarp`: コアプロトコルおよびプラットフォームライブラリ
* `/crypto`: 暗号ライブラリが使用する NTRU / libntrup ソース
* `/jni`: Android JNI バインディング
* `/test`: ユニットテストおよび Catch2 サブモジュール
* `/cmake`: CMake モジュール
* `/docs`: ユーザーおよび開発者向けドキュメント
* `/external`: 同梱サブモジュール
* `/contrib`: パッケージング、ブートストラップ、DNS、補助スクリプト

## LLARP 実行ファイル `(/daemon)`

* `main.cpp`: `llarpd` エントリーポイント、CLI フラグ、設定生成

## LLARP 公開ヘッダ `(/include)`

* `llarp.hpp`: LLARP 実行ファイル向けの半内部 C++ ヘッダ

## LLARP コアライブラリ `(/llarp)`

* `/llarp`: context、nodedb、bootstrap などの残りのコンパイル単位
* `/llarp/android`: Android プラットフォーム互換シム
* `/llarp/config`: 設定構造体、生成、パース、バリデーション
* `/llarp/consensus`: ネットワーク合意およびリレー間テスト
* `/llarp/constants`: コンパイル時定数およびデフォルトパス
* `/llarp/crypto`: 暗号インターフェースと実装
* `/llarp/dht`: DHT メッセージ構造体、パース、検証、ハンドラ
* `/llarp/dns`: DNS ワイヤパーサ、リゾルバ、サーバ、リライタ、インターセプタ
* `/llarp/encoding`: bencode および関連エンコーディング補助
* `/llarp/ev`: イベントループのインターフェースと実装
* `/llarp/exit`: クライアントが `[network] exit=true` を設定した際の出口ノードセッションバックエンド
* `/llarp/handlers`: パケットエンドポイントフロントエンド（`tun`、`.snode` 用 `exit`、`null`）
* `/llarp/iwp`: LLARP ノード間で使用する UDP ワイヤプロトコル
* `/llarp/layers`: 進行中のリファクタリングで使われるレイヤースタブ
* `/llarp/link`: ノード間リンク層通信
* `/llarp/linux`: sd-bus DNS 統合を含む Linux 固有ヘルパ
* `/llarp/messages`: リンク層メッセージのパースと処理
* `/llarp/net`: IP アドレス、IP 範囲、sockaddr ヘルパ
* `/llarp/path`: クライアントおよびリレー用のオニオンルーティングパスロジック
* `/llarp/router`: ルーターランタイムオブジェクト
* `/llarp/routing`: パス経由で送信されるオニオンルーティングメッセージ
* `/llarp/runtime`: コルーチンアクターおよびタスクヘルパ
* `/llarp/serialize`: メッセージシリアライズヘルパ
* `/llarp/service`: `.loki` エンドポイントバックエンド
* `/llarp/util`: ユーティリティ関数
* `/llarp/vpn`: 対応各プラットフォーム向けのトンネル実装

## コンポーネント間の関係

### `/llarp/service` / `/llarp/handlers` / `/llarp/exit`

LLARP 上のトラフィックはフロントエンドとバックエンドで構成されます。

バックエンドはパス経由で内部形式のデータ送受信を行い、フロー管理、検索、タイムアウト、ハンドオーバー、LLARP セッション状態を担います。

フロントエンドは OS からの IP パケットをバックエンド向けに変換し、バックエンドからのペイロードを IP パケットとして OS へ書き戻します。

クライアントトラフィックは `/llarp/service` の `.loki` バックエンドと `tun` フロントエンドを使用します。リレーの `.snode` トラフィックは `handlers/exit` フロントエンドを使用します。インターネット出口として動作する場合は `/llarp/exit` を使用します。

何もしない `null` フロントエンドもあります。

### `/llarp/ev` / `/llarp/net` / `/llarp/vpn`

OS・プラットフォーム固有のコードの大半を含みます。`MakeNativePlatform` は現在 Linux、Android、Apple を接続しています。FreeBSD には VPN プラットフォームがありません。Windows トンネルヘッダは存在しますが選択されていません。

### `/llarp/link` / `/llarp/iwp`

ノード間トラフィックロジックと UDP ワイヤプロトコルです。

## 同梱ライブラリ `(/external)`

現在のサブモジュール:

* `CLI11`
* `fmt`
* `spdlog`

`test/Catch2` は別個のテスト用サブモジュールです。

## Contrib `(/contrib)`

* `/contrib/format.sh`: clang-format 23 ヘルパ。インストールされていれば swiftformat も実行
* `/contrib/NetworkManager`: `.loki` / `.snode` 用 dnsmasq スニペット
* `/contrib/apparmor`: `llarpd` 用 AppArmor プロファイル
* `/contrib/systemd`: サンプル `llarp.service`
* `/contrib/systemd-resolved`: polkit および resolved ドロップインファイル
* `/contrib/lokinet-resolvconf`: resolvconf 補助スクリプト
* `/contrib/bootstrap`: 署名済みブートストラップファイルとリスト生成ツール
* `/contrib/configs`: サンプル ini スニペット
* `/contrib/docker`: コンテナエントリーポイントとサンプル設定
* `/contrib/ci`: 旧 CI 補助スクリプト
* `/contrib/cross` および `/contrib/cross.sh`: クロスコンパイル補助
* `/contrib/android.sh` および `/contrib/android-configure.sh`
* `/contrib/py`: keygen を含む Python ヘルパ

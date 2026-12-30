# Reeflat Marketplace

## Submit an extension · 提交拓展

1. Add the GitHub topic `reeflat-plugin` or `reeflat-theme`. Use one public repository per extension. Set the manifest URL to that repository.
2. Publish a stable release with tag `vX.Y.Z` and one `package.zip` (up to 64 MiB). Run the pinned Reeflat verifier with `--market` first.
3. Discovery proposes a registry PR. You can also submit the generated record yourself. Only reviewed, merged entries are eligible for publication.

Keep the executable JavaScript entry within 1 MiB. Put large static files in separate declared resources. If you see `market_package_quota`, open a marketplace issue with the release URL and package size for manual review. Private packages can be checked with `--local` in the SDK.

一个公开仓库只绑定一个拓展。插件使用 `reeflat-plugin`，主题使用 `reeflat-theme`。清单地址须指向该仓库。
用固定版本的 Reeflat 验证器执行 `--market` 检查。发布正式版，标签为 `vX.Y.Z`。上传唯一的 `package.zip`，上限 64 MiB。
入口 JavaScript 最多 1 MiB。请将大型静态资源单独声明。
如遇 `market_package_quota`，请在市场仓库提交 Issue，附发布链接和包体大小，申请人工复核。私有包可用 SDK 的 `--local` 检查。
发现任务生成登记提案。作者也可提交生成的登记文件。请单独提交该文件。合并后才能发布。

Keys are global and permanent across plugins and themes. Built-in keys are reserved. The repository and owner IDs establish identity. Compatible updates require a higher version. Transfers require explicit review. A withdrawal leaves a tombstone.

插件和主题共用唯一标识。内置标识不可用。仓库与所有者按数字 ID 绑定。升级须升版并兼容。转让须人工复核。撤销后保留标识。

AGPL-3.0-only

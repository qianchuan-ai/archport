# Archport · 品牌资产

> arch（拱）+ port（端口）。进门第一眼，全屋谁在跑一目了然。

## 文件

| 文件 | 用途 |
|---|---|
| `archport-mark.svg` | 图标，深色背景 |
| `archport-mark-light.svg` | 图标，浅色背景 |
| `archport-lockup.svg` | 横版组合（图标＋字），深色背景 |
| `archport-lockup-light.svg` | 横版组合，浅色背景 |
| `favicon.svg` | 浏览器标签，几何已为 16px 加粗 |
| `favicon-32.png` | 32px 位图后备（透明底） |
| `preview.html` | 资产总览，浏览器直接打开 |
| `logo-concepts.html` | 早期三方向探索稿，留档 |

## 配色

| | 深色主题 | 浅色主题 |
|---|---|---|
| 主色 | `#6C63FF` | `#4F46D6` |
| 辅助 | `#22D3EE` | `#0E9BB5` |
| 底色 | `#080B14` | `#E7EBF3` |
| 文字 | `#E7EAF0` | `#141A2B` |

## 结构

拱门＝入口，门内三根高低不同的柱子＝服务清单，中间那根亮青＝当前在跑的那个。
柱子高低不齐是有意的：不同服务本来就长短不一，不是整齐的装饰。

## 用法

浏览器图标：

```html
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="alternate icon" href="/favicon-32.png" sizes="32x32">
```

GitHub 仓库头像用 `archport-mark.svg`，导 512×512 PNG 上传。

## 注意

- `lockup` 里的 **Archport** 是 SVG `<text>`，依赖系统字体渲染。要绝对一致的效果，请在 Figma／Illustrator 里转曲后另存。
- 图标留白不少于图标宽度的 1/4。
- 单独用图标时不要低于 16px，低于就用 `favicon.svg`（那版线条加粗过）。

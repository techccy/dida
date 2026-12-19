/**
 * 图片发送管线（§5.8）【2026-12-19 新增】：
 * File/Blob → 校验或压缩 → { mime, data(b64), previewUrl }。
 *
 * 规则：
 * - ≤512KB 且 mime 在白名单内 → 原样发送（保留 GIF 动画等原始字节）；
 * - 超限位图 → createImageBitmap + canvas 重编码（长边 2048px、JPEG q0.85 起，
 *   逐级降质/缩边直到 ≤512KB，仍超限则抛 ImageTooLargeError）；
 * - 压缩只保留首帧：超限动图会被压成静态图（§18 如实声明）；
 * - SVG/HEIC 等白名单外类型：SVG 直接拒绝（脚本面），其余尝试重编码、失败即拒绝。
 *
 * base64 采用分块编码（String.fromCharCode 展开有栈深上限，512KB 需分块）。
 */
import { IMG_MIMES, IMG_MAX_BYTES, type ImgPayload } from "@dida/shared";

export class ImageUnsupportedError extends Error {
  constructor() {
    super("不支持的图片格式");
    this.name = "ImageUnsupportedError";
  }
}

export class ImageTooLargeError extends Error {
  constructor() {
    super("图片过大，压缩后仍超过 512KB");
    this.name = "ImageTooLargeError";
  }
}

export interface PreparedImg extends ImgPayload {
  /** 预览用 blob URL（发送/取消后需 revokeObjectURL） */
  previewUrl: string;
}

/** 分块 base64 编码（0x8000 字符展开在引擎栈深安全范围内） */
function bytesToB64Chunked(b: Uint8Array): string {
  let s = "";
  const CH = 0x8000;
  for (let i = 0; i < b.length; i += CH) {
    s += String.fromCharCode(...b.subarray(i, i + CH));
  }
  return btoa(s);
}

/** 压缩档位：长边 px × JPEG 质量，从高质量到低逐级尝试 */
const COMPRESS_STEPS: Array<[number, number]> = [
  [2048, 0.85],
  [2048, 0.7],
  [2048, 0.55],
  [1536, 0.7],
  [1024, 0.6],
  [1024, 0.45],
];

function canvasToBlob(canvas: HTMLCanvasElement, q: number): Promise<Blob> {
  return new Promise((resolve, reject) => {
    canvas.toBlob(
      (blob) => (blob ? resolve(blob) : reject(new ImageUnsupportedError())),
      "image/jpeg",
      q,
    );
  });
}

/** 位图重编码：按档位缩边 + 降质，直到 ≤512KB */
async function compressToCap(file: Blob): Promise<Blob> {
  let bitmap: ImageBitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    throw new ImageUnsupportedError();
  }
  try {
    const long = Math.max(bitmap.width, bitmap.height);
    for (const [maxSide, q] of COMPRESS_STEPS) {
      const scale = Math.min(1, maxSide / Math.max(1, long));
      const w = Math.max(1, Math.round(bitmap.width * scale));
      const h = Math.max(1, Math.round(bitmap.height * scale));
      const canvas = document.createElement("canvas");
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext("2d");
      if (!ctx) throw new ImageUnsupportedError();
      // JPEG 无透明通道：白底填充避免透明区变黑
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, w, h);
      ctx.drawImage(bitmap, 0, 0, w, h);
      const blob = await canvasToBlob(canvas, q);
      if (blob.size <= IMG_MAX_BYTES) return blob;
    }
    throw new ImageTooLargeError();
  } finally {
    bitmap.close();
  }
}

/** File/Blob → 可发送图片 payload；失败抛 ImageUnsupportedError / ImageTooLargeError */
export async function prepareImageFile(file: Blob): Promise<PreparedImg> {
  const mime = (file.type || "").toLowerCase();
  const bytes = new Uint8Array(await file.arrayBuffer());

  if (bytes.length > 0 && bytes.length <= IMG_MAX_BYTES && (IMG_MIMES as readonly string[]).includes(mime)) {
    // 原样发送：保留原始字节（GIF 动画、PNG 透明等）
    return {
      mime,
      data: bytesToB64Chunked(bytes),
      previewUrl: URL.createObjectURL(new Blob([bytes], { type: mime })),
    };
  }

  if (mime === "image/svg+xml") throw new ImageUnsupportedError();
  if (bytes.length === 0) throw new ImageUnsupportedError();

  const compressed = await compressToCap(file);
  const cBytes = new Uint8Array(await compressed.arrayBuffer());
  return {
    mime: "image/jpeg",
    data: bytesToB64Chunked(cBytes),
    previewUrl: URL.createObjectURL(new Blob([cBytes], { type: "image/jpeg" })),
  };
}

export function disposePreparedImg(img: PreparedImg | null): void {
  if (img) URL.revokeObjectURL(img.previewUrl);
}

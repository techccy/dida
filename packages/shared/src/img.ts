/**
 * 图片消息 payload（§5.8）【决策 2026-12-19 新增】
 * 明文 JSON 内嵌 img 字段 { mime, data }：data 为图片字节的 base64（不含 data: 前缀）。
 * 服务端只见密文，形状校验由收发双方在加解密层执行——与 packet/wm 同策略：
 * 字段存在但形状非法 = 视为篡改，按解密失败丢弃。
 */
import { IMG_MIMES, IMG_MAX_BYTES } from "./constants";
import { b64ToBytes } from "./code";

export interface ImgPayload {
  /** MIME 类型，必须在 IMG_MIMES 白名单内（SVG 有脚本面，不放行） */
  mime: string;
  /** 图片字节的 base64（解码后 ≤ IMG_MAX_BYTES） */
  data: string;
}

/** base64 宽松形态校验（标准字母表 + padding；解码合法性由 b64ToBytes 兜底） */
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

/** 512KB 图片的 base64 最大字符数（4/3 膨胀，向上取整后再留 4KB 余量） */
const IMG_B64_MAX_CHARS = Math.ceil((IMG_MAX_BYTES * 4) / 3) + 4096;

/**
 * 校验 img payload 形状：
 * mime ∈ 白名单、data 为合法 base64、解码后字节数 ≤ IMG_MAX_BYTES。
 */
export function isValidImgPayload(img: unknown): img is ImgPayload {
  if (typeof img !== "object" || img === null) return false;
  const { mime, data } = img as Record<string, unknown>;
  if (typeof mime !== "string" || typeof data !== "string") return false;
  if (!(IMG_MIMES as readonly string[]).includes(mime)) return false;
  if (data.length === 0 || data.length > IMG_B64_MAX_CHARS) return false;
  if (!B64_RE.test(data)) return false;
  try {
    if (b64ToBytes(data).length > IMG_MAX_BYTES) return false;
  } catch {
    return false;
  }
  return true;
}

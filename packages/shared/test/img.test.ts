import { describe, it, expect } from "vitest";
import { IMG_MAX_BYTES } from "../src/constants";
import { isValidImgPayload } from "../src/img";

/** 生成 n 字节的合法 base64（全零字节即可） */
function b64Of(n: number): string {
  return btoa("\x00".repeat(n));
}

describe("isValidImgPayload（§5.8 图片 payload 形状校验）", () => {
  it("合法 payload：白名单 mime + 合法 base64", () => {
    expect(
      isValidImgPayload({ mime: "image/png", data: b64Of(64) }),
    ).toBe(true);
    expect(
      isValidImgPayload({ mime: "image/jpeg", data: b64Of(1) }),
    ).toBe(true);
    expect(
      isValidImgPayload({ mime: "image/webp", data: b64Of(3) }),
    ).toBe(true);
    expect(
      isValidImgPayload({ mime: "image/gif", data: b64Of(1024) }),
    ).toBe(true);
  });

  it("512KB 上限内通过、超限拒绝", () => {
    const ok = isValidImgPayload({
      mime: "image/png",
      data: b64Of(IMG_MAX_BYTES),
    });
    expect(ok).toBe(true);
    const tooBig = isValidImgPayload({
      mime: "image/png",
      data: b64Of(IMG_MAX_BYTES + 1),
    });
    expect(tooBig).toBe(false);
  });

  it("mime 白名单外（含 SVG）拒绝", () => {
    expect(isValidImgPayload({ mime: "image/svg+xml", data: b64Of(8) })).toBe(
      false,
    );
    expect(isValidImgPayload({ mime: "image/heic", data: b64Of(8) })).toBe(
      false,
    );
    expect(isValidImgPayload({ mime: "text/html", data: b64Of(8) })).toBe(
      false,
    );
  });

  it("非对象 / 缺字段 / 字段类型错误拒绝", () => {
    expect(isValidImgPayload(null)).toBe(false);
    expect(isValidImgPayload("image/png")).toBe(false);
    expect(isValidImgPayload({ mime: "image/png" })).toBe(false);
    expect(isValidImgPayload({ data: b64Of(8) })).toBe(false);
    expect(
      isValidImgPayload({ mime: 1, data: b64Of(8) }),
    ).toBe(false);
    expect(
      isValidImgPayload({ mime: "image/png", data: 123 }),
    ).toBe(false);
  });

  it("base64 形态非法拒绝（空串 / 非法字符 / URL 安全字母表）", () => {
    expect(isValidImgPayload({ mime: "image/png", data: "" })).toBe(false);
    expect(
      isValidImgPayload({ mime: "image/png", data: "not base64!!" }),
    ).toBe(false);
    expect(
      isValidImgPayload({ mime: "image/png", data: "a-b_c" }),
    ).toBe(false);
    expect(
      isValidImgPayload({ mime: "image/png", data: b64Of(8) + "\n" }),
    ).toBe(false);
  });
});

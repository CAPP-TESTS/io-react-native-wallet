import { requireNativeModule } from "expo";
import { Platform } from "react-native";

import {
  generateHardwareKey,
  generateHardwareSignatureWithAssertion,
  getAttestation,
  isAttestationServiceAvailable,
  isIntegrityError,
  isPlayServicesAvailable,
  prepareIntegrityToken,
  requestIntegrityToken,
} from "..";

jest.mock("expo", () => ({
  requireNativeModule: jest.fn(),
}));

jest.mock("react-native", () => ({
  Platform: { OS: "ios" },
}));

const nativeModule = {
  generateHardwareKey: jest.fn().mockResolvedValue("hardware-key"),
  generateHardwareSignatureWithAssertion: jest
    .fn()
    .mockResolvedValue("signature"),
  getAttestation: jest.fn().mockResolvedValue("attestation"),
  isAttestationServiceAvailable: jest.fn().mockResolvedValue(true),
  isPlayServicesAvailable: jest.fn().mockResolvedValue(true),
  prepareIntegrityToken: jest.fn().mockResolvedValue(undefined),
  requestIntegrityToken: jest.fn().mockResolvedValue("integrity-token"),
};

const setPlatform = (platform: string) => {
  Object.defineProperty(Platform, "OS", {
    configurable: true,
    value: platform,
  });
};

beforeEach(() => {
  jest.clearAllMocks();
  setPlatform("ios");
  jest.mocked(requireNativeModule).mockReturnValue(nativeModule);
});

describe("Expo integrity module", () => {
  it("calls the iOS native functions", async () => {
    await expect(isAttestationServiceAvailable()).resolves.toBe(true);
    await expect(generateHardwareKey()).resolves.toBe("hardware-key");
    await expect(
      generateHardwareSignatureWithAssertion("client-data", "key-tag"),
    ).resolves.toBe("signature");
    await expect(getAttestation("challenge", "key-tag")).resolves.toBe(
      "attestation",
    );

    expect(nativeModule.isAttestationServiceAvailable).toHaveBeenCalledWith();
    expect(nativeModule.generateHardwareKey).toHaveBeenCalledWith();
    expect(
      nativeModule.generateHardwareSignatureWithAssertion,
    ).toHaveBeenCalledWith("client-data", "key-tag");
    expect(nativeModule.getAttestation).toHaveBeenCalledWith(
      "challenge",
      "key-tag",
    );
  });

  it("calls the Android native functions", async () => {
    setPlatform("android");

    await expect(isPlayServicesAvailable()).resolves.toBe(true);
    await expect(prepareIntegrityToken("12345")).resolves.toBeUndefined();
    await expect(requestIntegrityToken("request-hash")).resolves.toBe(
      "integrity-token",
    );
    await expect(getAttestation("challenge", "key-tag")).resolves.toBe(
      "attestation",
    );

    expect(nativeModule.isPlayServicesAvailable).toHaveBeenCalledWith();
    expect(nativeModule.prepareIntegrityToken).toHaveBeenCalledWith("12345");
    expect(nativeModule.requestIntegrityToken).toHaveBeenCalledWith(
      "request-hash",
    );
    expect(nativeModule.getAttestation).toHaveBeenCalledWith(
      "challenge",
      "key-tag",
    );
  });

  it("passes null when no request hash is provided", async () => {
    setPlatform("android");

    await requestIntegrityToken();

    expect(nativeModule.requestIntegrityToken).toHaveBeenCalledWith(null);
  });

  it("preserves the native integrity rejection", async () => {
    const rejection = Object.assign(new Error("Key generation failed"), {
      code: "GENERATION_KEY_FAILED",
    });
    nativeModule.generateHardwareKey.mockRejectedValue(rejection);

    await expect(generateHardwareKey()).rejects.toBe(rejection);
  });

  it("rejects with an Error when the platform is unsupported", async () => {
    setPlatform("android");

    const error = await generateHardwareKey().catch(
      (reason: unknown) => reason,
    );

    expect(error).toBeInstanceOf(Error);
    expect(error).toMatchObject({
      code: "PLATFORM_NOT_SUPPORTED",
      message: "PLATFORM_NOT_SUPPORTED",
    });
    expect(requireNativeModule).not.toHaveBeenCalled();
  });

  it("preserves rejections that do not contain a native error code", async () => {
    const rejection = new Error("unexpected native failure");
    nativeModule.generateHardwareKey.mockRejectedValue(rejection);

    await expect(generateHardwareKey()).rejects.toBe(rejection);
  });

  it("narrows the rejections to IntegrityError with isIntegrityError", async () => {
    const rejection = Object.assign(new Error("Key generation failed"), {
      code: "GENERATION_KEY_FAILED",
    });
    nativeModule.generateHardwareKey.mockRejectedValue(rejection);
    setPlatform("android");
    const unsupported = await generateHardwareKey().catch(
      (reason: unknown) => reason,
    );
    setPlatform("ios");
    const native = await generateHardwareKey().catch(
      (reason: unknown) => reason,
    );

    expect(isIntegrityError(unsupported)).toBe(true);
    // The code and message are read without casting once narrowed
    const narrowed = isIntegrityError(native)
      ? { code: native.code, message: native.message }
      : undefined;
    expect(narrowed).toEqual({
      code: "GENERATION_KEY_FAILED",
      message: "Key generation failed",
    });
  });

  it.each([
    ["an Error without code", new Error("GENERATION_KEY_FAILED")],
    [
      "an Error with an unknown code",
      Object.assign(new Error("failure"), { code: "UNKNOWN_CODE" }),
    ],
    [
      "an Error with a non string code",
      Object.assign(new Error("failure"), { code: 1 }),
    ],
    [
      "an object which is not an Error",
      { code: "GENERATION_KEY_FAILED", message: "failure" },
    ],
    ["a string", "GENERATION_KEY_FAILED"],
    ["null", null],
    ["undefined", undefined],
  ])("isIntegrityError returns false for %s", (_, error) => {
    expect(isIntegrityError(error)).toBe(false);
  });
});

#pragma once

#include "CoreMinimal.h"
#include "ECCrypto.h"
#include "KeyStoreUtils.h"

DECLARE_DELEGATE_TwoParams(FOnCitadelAuthorize, bool, FString);
DECLARE_DELEGATE(FOnCitadelLogout);

struct FCitadelRefreshState;

#include "AuthSessionManager.generated.h"

/**
 * Citadel token store for Auth.
 * Ports session-manager AuthSessionManager: persist tokens, POST /v1/auth/session,
 * decrypt session_data with the existing ECIES helper, and POST /v1/auth/logout.
 * Concurrent refreshes share a single in-flight request.
 */
UCLASS()
class WEB3AUTHSDK_API UAuthSessionManager : public UObject
{
	GENERATED_BODY()

public:
	void Configure(const FString& InCitadelServerUrl, UECCrypto* InCrypto, UKeyStoreUtils* InKeyStore);

	static FString Strip0x(const FString& Hex);
	static bool IsHexString(const FString& Value);
	/** 64-char hex, no 0x prefix. Wallet services require this shape. */
	static FString PadSessionHex(const FString& Hex);
	/** 0x-prefixed 64-char hex. */
	static FString NormalizeSessionId(const FString& Hex);

	bool SetTokens(const FString& InSessionId, const FString& InAccessToken, const FString& InRefreshToken, const FString& InIdToken);
	FString GetAccessToken() const;
	FString GetRefreshToken() const;
	FString GetIdToken() const;
	FString GetSessionId() const;
	void ClearSession();

	/** Refreshes tokens and returns decrypted session JSON. Clears storage on failure. */
	void Authorize(FOnCitadelAuthorize Callback);

	/** Citadel logout, then local token wipe. The callback always runs. */
	void Logout(FOnCitadelLogout Callback);

	virtual void BeginDestroy() override;

private:
	FString CitadelServerUrl;
	FString MemoryAccessToken;
	FString MemorySessionData;

	UPROPERTY(Transient)
	UECCrypto* Crypto = nullptr;

	UPROPERTY(Transient)
	UKeyStoreUtils* KeyStore = nullptr;

	FCitadelRefreshState* RefreshState = nullptr;

	void EnsureRefresh(bool bSkipIfFresh, FOnCitadelAuthorize Callback);
	void PerformRefresh(FOnCitadelAuthorize Callback);
	bool DecryptSessionData(const FString& SessionId, const FString& EncryptedJson, FString& OutPlain) const;
	void FinishRefresh(bool bSuccess, const FString& SessionData);
	FCitadelRefreshState& GetRefreshState();
};

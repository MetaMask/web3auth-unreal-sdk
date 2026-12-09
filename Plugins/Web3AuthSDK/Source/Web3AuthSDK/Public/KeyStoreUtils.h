#pragma once

#include "CoreMinimal.h"
#include "GameFramework/SaveGame.h"
#include "Kismet/GameplayStatics.h"
#include "KeyStoreUtils.generated.h"

UCLASS()
class UWeb3StorageAdapter : public USaveGame
{
    GENERATED_BODY()
public:
    UPROPERTY(VisibleAnywhere, Category = Basic)
        FString sessionId;

    UPROPERTY(VisibleAnywhere, Category = Basic)
        FString accessToken;

    UPROPERTY(VisibleAnywhere, Category = Basic)
        FString refreshToken;

    UPROPERTY(VisibleAnywhere, Category = Basic)
        FString idToken;

    UPROPERTY(VisibleAnywhere, Category = Basic)
        FString redirectUrl;
};

UCLASS()
class WEB3AUTHSDK_API UKeyStoreUtils : public UObject
{
    GENERATED_BODY()
public:
    UKeyStoreUtils();
    ~UKeyStoreUtils();

    /** Replaces the stored citadel token set. Empty fields clear that value. */
    void SaveSession(const FString& InSessionId, const FString& InAccessToken, const FString& InRefreshToken, const FString& InIdToken, const FString& InRedirectUrl);

    /** Updates only the fields that are non-empty, preserving the rest. */
    void UpdateSession(const FString& InSessionId, const FString& InAccessToken, const FString& InRefreshToken, const FString& InIdToken, const FString& InRedirectUrl);

    FString GetSessionId();
    FString GetAccessToken();
    FString GetRefreshToken();
    FString GetIdToken();
    FString GetRedirectUrl();
    void Clear();

private:
    UWeb3StorageAdapter* LoadOrCreate();
    void Persist(UWeb3StorageAdapter* SaveGameInstance);
};

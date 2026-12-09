#pragma once

#include "CoreMinimal.h"
#include "Http.h"
#include "JsonUtilities.h"
#include "GenericPlatform/GenericPlatformHttp.h"

DECLARE_DELEGATE_OneParam(FOnCreateSession, bool);
DECLARE_DELEGATE_TwoParams(FOnProjectConfig, bool, FString);

#include "Web3AuthApi.generated.h"

UENUM(BlueprintType)
enum class FLanguage : uint8
{
	en, de, ja, ko, zh, es, fr, pt, nl, tr
};

UENUM(BlueprintType)
enum class FThemeModes : uint8
{
	light, dark
};

USTRUCT()
struct FWhitelistResponse
{
    GENERATED_BODY()

    UPROPERTY()
    TArray<FString> urls;

    UPROPERTY()
    TMap<FString, FString> signed_urls;
};

USTRUCT(BlueprintType)
struct FWhiteLabelData
{
	GENERATED_BODY()

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString appName;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString logoLight;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString logoDark;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
    	FLanguage defaultLanguage = FLanguage::en;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    	FThemeModes mode;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		TMap<FString, FString> theme;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
    	FString appUrl;

    UPROPERTY(EditAnywhere, BlueprintReadWrite)
    	bool useLogoLoader = false;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString tncLink;

	UPROPERTY(EditAnywhere, BlueprintReadWrite)
		FString privacyPolicy;

	FWhiteLabelData() {};

	void operator= (const FWhiteLabelData& other) {
		appName = other.appName;
		logoLight = other.logoLight;
		logoDark = other.logoDark;
		defaultLanguage = other.defaultLanguage;
		mode = other.mode;
		theme = other.theme;
		appUrl = other.appUrl;
		useLogoLoader = other.useLogoLoader;
		tncLink = other.tncLink;
		privacyPolicy = other.privacyPolicy;
	}

	bool IsEmpty() const
	{
		return appName.IsEmpty() && logoLight.IsEmpty() && logoDark.IsEmpty() && appUrl.IsEmpty()
			&& theme.Num() == 0 && tncLink.IsEmpty() && privacyPolicy.IsEmpty();
	}
};

USTRUCT()
struct FStoreApiResponse
{
    GENERATED_BODY()

    UPROPERTY()
        FString message;

    UPROPERTY()
        bool success = false;
};

USTRUCT()
struct FLogoutApiRequest
{
    GENERATED_BODY()

    UPROPERTY()
        FString key;

    UPROPERTY()
        FString data;

    UPROPERTY()
        FString signature;

    UPROPERTY()
        int32 timeout = 0;

    UPROPERTY()
        FString allowedOrigin;

    UPROPERTY()
        FString sessionNamespace;
};

USTRUCT()
struct FSessionResponse
{
    GENERATED_BODY()

    UPROPERTY()
    FString sessionId;

    UPROPERTY()
    FString accessToken;

    UPROPERTY()
    FString refreshToken;

    UPROPERTY()
    FString idToken;
};

USTRUCT()
struct FRedirectResponse
{
    GENERATED_BODY()

    UPROPERTY()
    FString actionType;

    UPROPERTY()
    FString sessionId;

    UPROPERTY()
    FString accessToken;

    UPROPERTY()
    FString refreshToken;

    UPROPERTY()
    FString idToken;
};

USTRUCT(BlueprintType)
struct FSignResponse
{
    GENERATED_BODY()

public:
    UPROPERTY()
    bool success = false;

    UPROPERTY()
    FString result;

    UPROPERTY()
    FString error;

    FSignResponse() {};

    FString ToString() const {
        return FString::Printf(TEXT("success: %s, result: %s, error: %s"),
            success ? TEXT("true") : TEXT("false"), *result, *error);
    }
};

UCLASS()
class WEB3AUTHSDK_API UWeb3AuthApi : public UObject
{
    GENERATED_BODY()

public:
    static UWeb3AuthApi* GetInstance();

    void CreateSession(const FString& StorageServerUrl, const FLogoutApiRequest& SessionRequest, FOnCreateSession Callback);

    void FetchProjectConfig(const FString& DashboardApiUrl, const FString& ProjectId, const FString& Network, const FString& BuildEnv, const FString& AaProvider, FOnProjectConfig Callback);

private:
    UWeb3AuthApi();

    static UWeb3AuthApi* Instance;
};

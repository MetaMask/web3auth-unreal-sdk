#include "Web3AuthApi.h"

#include "Serialization/JsonSerializer.h"
#include "Serialization/JsonWriter.h"

namespace
{
	FString TrimTrailingSlash(FString Url)
	{
		while (Url.EndsWith(TEXT("/")))
		{
			Url.LeftChopInline(1);
		}
		return Url;
	}

	bool IsSuccessStatus(int32 StatusCode)
	{
		return StatusCode >= 200 && StatusCode < 300;
	}

	FString SessionRequestToJson(const FLogoutApiRequest& SessionRequest)
	{
		TSharedRef<FJsonObject> Body = MakeShared<FJsonObject>();
		Body->SetStringField(TEXT("key"), SessionRequest.key);
		Body->SetStringField(TEXT("data"), SessionRequest.data);
		Body->SetStringField(TEXT("signature"), SessionRequest.signature);
		Body->SetNumberField(TEXT("timeout"), SessionRequest.timeout);
		if (!SessionRequest.allowedOrigin.IsEmpty())
		{
			Body->SetStringField(TEXT("allowedOrigin"), SessionRequest.allowedOrigin);
		}
		if (!SessionRequest.sessionNamespace.IsEmpty())
		{
			Body->SetStringField(TEXT("namespace"), SessionRequest.sessionNamespace);
		}

		FString Out;
		const TSharedRef<TJsonWriter<>> Writer = TJsonWriterFactory<>::Create(&Out);
		FJsonSerializer::Serialize(Body, Writer);
		return Out;
	}
}

UWeb3AuthApi* UWeb3AuthApi::Instance = nullptr;

UWeb3AuthApi* UWeb3AuthApi::GetInstance()
{
    if (!Instance) {
        Instance = NewObject<UWeb3AuthApi>();
        Instance->AddToRoot();
    }
    return Instance;
}

void UWeb3AuthApi::CreateSession(const FString& StorageServerUrl, const FLogoutApiRequest& SessionRequest, FOnCreateSession Callback)
{
    const FString Url = TrimTrailingSlash(StorageServerUrl) + TEXT("/v2/store/set");
    TSharedRef<IHttpRequest, ESPMode::ThreadSafe> Request = FHttpModule::Get().CreateRequest();
    Request->SetVerb(TEXT("POST"));
    Request->SetURL(Url);
    Request->SetHeader(TEXT("Content-Type"), TEXT("application/json"));
    Request->SetContentAsString(SessionRequestToJson(SessionRequest));

    Request->OnProcessRequestComplete().BindLambda([Callback](FHttpRequestPtr, FHttpResponsePtr Response, bool bConnected)
    {
        const int32 StatusCode = Response.IsValid() ? Response->GetResponseCode() : 0;
        if (bConnected && Response.IsValid() && IsSuccessStatus(StatusCode))
        {
            Callback.ExecuteIfBound(true);
            return;
        }
        UE_LOG(LogTemp, Error, TEXT("CreateSession failed (%d)"), StatusCode);
        Callback.ExecuteIfBound(false);
    });

    Request->ProcessRequest();
}

void UWeb3AuthApi::FetchProjectConfig(const FString& DashboardApiUrl, const FString& ProjectId, const FString& Network, const FString& BuildEnv, const FString& AaProvider, FOnProjectConfig Callback)
{
    FString Url = FString::Printf(
        TEXT("%s/api/v2/configuration?project_id=%s&network=%s&build_env=%s"),
        *TrimTrailingSlash(DashboardApiUrl),
        *FGenericPlatformHttp::UrlEncode(ProjectId),
        *FGenericPlatformHttp::UrlEncode(Network),
        *FGenericPlatformHttp::UrlEncode(BuildEnv));
    if (!AaProvider.IsEmpty())
    {
        Url += TEXT("&aa_provider=") + FGenericPlatformHttp::UrlEncode(AaProvider);
    }

    TSharedRef<IHttpRequest, ESPMode::ThreadSafe> Request = FHttpModule::Get().CreateRequest();
    Request->SetVerb(TEXT("GET"));
    Request->SetURL(Url);
    Request->OnProcessRequestComplete().BindLambda([Callback](FHttpRequestPtr, FHttpResponsePtr Response, bool bConnected)
    {
        const int32 StatusCode = Response.IsValid() ? Response->GetResponseCode() : 0;
        if (bConnected && Response.IsValid() && IsSuccessStatus(StatusCode))
        {
            Callback.ExecuteIfBound(true, Response->GetContentAsString());
            return;
        }
        UE_LOG(LogTemp, Error, TEXT("FetchProjectConfig failed (%d)"), StatusCode);
        Callback.ExecuteIfBound(false, FString());
    });

    Request->ProcessRequest();
}

UWeb3AuthApi::UWeb3AuthApi()
{
}

#include "Web3AuthAnalytics.h"

#include "HttpModule.h"
#include "Interfaces/IHttpResponse.h"
#include "Misc/Base64.h"
#include "Serialization/JsonSerializer.h"
#include "Serialization/JsonWriter.h"

namespace
{
	const TCHAR* SegmentTrackUrl = TEXT("https://api.segment.io/v1/track");
	const TCHAR* SegmentWriteKeyProd = TEXT("f6LbNqCeVRf512ggdME4b6CyflhF1tsX");
	const TCHAR* SegmentWriteKeyDev = TEXT("rpE5pCcpA6ME2oFu2TbuVydhOXapjHs3");

	TMap<FString, FString> GlobalProperties;
	bool bUseDevKey = false;

	FString ToBase64Utf8(const FString& Text)
	{
		const FTCHARToUTF8 Utf8(*Text);
		return FBase64::Encode(reinterpret_cast<const uint8*>(Utf8.Get()), Utf8.Length());
	}
}

void FWeb3AuthAnalytics::SetGlobalProperties(const TMap<FString, FString>& Properties)
{
	for (const TPair<FString, FString>& Pair : Properties)
	{
		GlobalProperties.Add(Pair.Key, Pair.Value);
		if (Pair.Key == TEXT("auth_build_env"))
		{
			bUseDevKey = Pair.Value.Equals(TEXT("testing"), ESearchCase::IgnoreCase);
		}
	}
}

void FWeb3AuthAnalytics::Reset()
{
	GlobalProperties.Reset();
	bUseDevKey = false;
}

void FWeb3AuthAnalytics::Track(const FString& EventName, const TMap<FString, FString>& Properties)
{
	if (EventName.IsEmpty())
	{
		return;
	}

	TSharedRef<FJsonObject> PropertiesJson = MakeShared<FJsonObject>();
	for (const TPair<FString, FString>& Pair : GlobalProperties)
	{
		PropertiesJson->SetStringField(Pair.Key, Pair.Value);
	}
	for (const TPair<FString, FString>& Pair : Properties)
	{
		PropertiesJson->SetStringField(Pair.Key, Pair.Value);
	}
	PropertiesJson->SetStringField(TEXT("sdk_name"), TEXT("unreal"));
	PropertiesJson->SetStringField(TEXT("sdk_version"), SdkVersion);
	PropertiesJson->SetStringField(TEXT("login_source"), TEXT("web3auth-unreal"));

	FString AnonymousId = TEXT("web3auth-unreal");
	if (const FString* ClientId = GlobalProperties.Find(TEXT("web3auth_client_id")))
	{
		if (!ClientId->IsEmpty())
		{
			AnonymousId = *ClientId;
		}
	}

	TSharedRef<FJsonObject> Body = MakeShared<FJsonObject>();
	Body->SetStringField(TEXT("anonymousId"), AnonymousId);
	Body->SetStringField(TEXT("event"), EventName);
	Body->SetObjectField(TEXT("properties"), PropertiesJson);

	FString Payload;
	const TSharedRef<TJsonWriter<>> Writer = TJsonWriterFactory<>::Create(&Payload);
	FJsonSerializer::Serialize(Body, Writer);

	const FString WriteKey = bUseDevKey ? SegmentWriteKeyDev : SegmentWriteKeyProd;
	TSharedRef<IHttpRequest, ESPMode::ThreadSafe> Request = FHttpModule::Get().CreateRequest();
	Request->SetVerb(TEXT("POST"));
	Request->SetURL(SegmentTrackUrl);
	Request->SetHeader(TEXT("Content-Type"), TEXT("application/json"));
	Request->SetHeader(TEXT("Authorization"), TEXT("Basic ") + ToBase64Utf8(WriteKey + TEXT(":")));
	Request->SetContentAsString(Payload);
	Request->OnProcessRequestComplete().BindLambda([](FHttpRequestPtr, FHttpResponsePtr, bool) {});
	Request->ProcessRequest();
}

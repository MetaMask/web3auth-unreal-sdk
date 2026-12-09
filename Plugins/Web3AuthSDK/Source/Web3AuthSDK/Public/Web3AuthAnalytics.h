#pragma once

#include "CoreMinimal.h"

/** Fire-and-forget Segment HTTP track calls. Failures never block auth. */
class WEB3AUTHSDK_API FWeb3AuthAnalytics
{
public:
	static void SetGlobalProperties(const TMap<FString, FString>& Properties);
	static void Track(const FString& EventName, const TMap<FString, FString>& Properties = TMap<FString, FString>());
	static void Reset();

	static constexpr const TCHAR* SdkVersion = TEXT("3.0.0");
};

#pragma once

enum RTL_FEATURE_CONFIGURATION_TYPE : ULONG
{
	RtlFeatureConfigurationBoot,
	RtlFeatureConfigurationRuntime,
	RtlFeatureConfigurationCount
};

enum class RTL_FEATURE_ENABLED_STATE : ULONG
{
	Default,
	Disabled,
	Enabled
};

enum class RTL_FEATURE_CONFIGURATION_PRIORITY : ULONG
{
	ImageDefault,
	EKB,
	Safeguard,
	ImageDefaultEditionOverride,
	Service,
	Dynamic = 6,
	User = 8,
	Security,
	UserPolicy,
	Test = 12,
	ImageOverride = 15,
};

enum class RTL_FEATURE_VARIANT_PAYLOAD_KIND : ULONG
{
	None,
	Resident,
	External
};

enum class RTL_FEATURE_CONFIGURATION_OPERATION : ULONG
{
	None,
	FeatureState,
	VariantState,
	ResetState
};

enum BSD_FEATURE_CONFIGURATION_STATE : ULONG
{
	Uninitialized,
	BootPending,
	LKGPending,
	RollbackPending,
	Committed
};

// rev
typedef struct RTL_FEATURE_CONFIGURATION
{
	ULONG FeatureId;
	union
	{
		ULONG Flags;
		struct
		{
			RTL_FEATURE_CONFIGURATION_PRIORITY Priority : 4;
			RTL_FEATURE_ENABLED_STATE EnabledState : 2;
			ULONG IsWexpConfiguration : 1;
			ULONG HasSubscriptions : 1;
			ULONG Variant : 6;
			RTL_FEATURE_VARIANT_PAYLOAD_KIND VariantPayloadKind : 2;
			ULONG Reserved : 16;
		};
	};
	ULONG VariantPayload;
} *PRTL_FEATURE_CONFIGURATION;

typedef struct RTL_FEATURE_USAGE_REPORT
{
	ULONG FeatureId;
	USHORT ReportingKind;
	USHORT ReportingOptions;
} *PRTL_FEATURE_USAGE_REPORT;

EXTERN_C_START

NTSYSAPI
NTSTATUS
NTAPI
RtlQueryFeatureConfiguration(
	_In_ ULONG FeatureId,
	_In_ RTL_FEATURE_CONFIGURATION_TYPE FeatureType,
	_Inout_ PULONGLONG ChangeStamp,
	_In_ PRTL_FEATURE_CONFIGURATION FeatureConfiguration
);

NTSYSAPI
NTSTATUS
NTAPI
RtlQueryAllFeatureConfigurations(
	_In_ RTL_FEATURE_CONFIGURATION_TYPE featureConfigurationType,
	_Inout_ PULONGLONG changeStamp,
	_In_ PRTL_FEATURE_CONFIGURATION FeatureConfiguration,
	_Inout_ PSIZE_T featureConfigurationCount
);

NTSYSAPI
ULONGLONG
NTAPI
RtlQueryFeatureConfigurationChangeStamp();

NTSYSAPI
NTSTATUS
NTAPI
RtlSetFeatureConfigurations(
	_Inout_ PULONGLONG ChangeStamp,
	_In_ RTL_FEATURE_CONFIGURATION_TYPE FeatureType,
	_In_ PRTL_FEATURE_CONFIGURATION FeatureConfiguration,
	_In_ SIZE_T FeatureConfigurationCount
);

// rev
NTSYSAPI
NTSTATUS
NTAPI
RtlQueryFeatureUsageNotificationSubscriptions(
	_Out_ PRTL_FEATURE_CONFIGURATION FeatureConfiguration,
	_Inout_ PULONG FeatureConfigurationCount
);

typedef VOID(NTAPI* PRTL_FEATURE_CONFIGURATION_CHANGE_NOTIFICATION)(
	_In_opt_ PVOID Context
	);

// rev
NTSYSAPI
NTSTATUS
NTAPI
RtlRegisterFeatureConfigurationChangeNotification(
	_In_ PRTL_FEATURE_CONFIGURATION_CHANGE_NOTIFICATION Callback,
	_In_opt_ PVOID Context,
	_Inout_opt_ PULONGLONG ChangeStamp,
	_Out_ PHANDLE NotificationHandle
);

// rev
NTSYSAPI
NTSTATUS
NTAPI
RtlUnregisterFeatureConfigurationChangeNotification(
	_In_ HANDLE NotificationHandle
);

// rev
NTSYSAPI
NTSTATUS
NTAPI
RtlSubscribeForFeatureUsageNotification(
	_In_ PRTL_FEATURE_CONFIGURATION FeatureConfiguration,
	_In_ ULONG FeatureConfigurationCount
);

// rev
NTSYSAPI
NTSTATUS
NTAPI
RtlUnsubscribeFromFeatureUsageNotifications(
	_In_ PRTL_FEATURE_CONFIGURATION FeatureConfiguration,
	_In_ ULONG FeatureConfigurationCount
);

EXTERN_C_END


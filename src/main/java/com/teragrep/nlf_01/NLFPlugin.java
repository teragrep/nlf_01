/*
 * Teragrep Neon log format plugin for AKV_01
 * Copyright (C) 2025 Suomen Kanuuna Oy
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 *
 * Additional permission under GNU Affero General Public License version 3
 * section 7
 *
 * If you modify this Program, or any covered work, by linking or combining it
 * with other code, such other code is not for that reason alone subject to any
 * of the requirements of the GNU Affero GPL version 3 as long as this Program
 * is the same Program as licensed from Suomen Kanuuna Oy without any additional
 * modifications.
 *
 * Supplemented terms under GNU Affero General Public License version 3
 * section 7
 *
 * Origin of the software must be attributed to Suomen Kanuuna Oy. Any modified
 * versions must be marked as "Modified version of" The Program.
 *
 * Names of the licensors and authors may not be used for publicity purposes.
 *
 * No rights are granted for use of trade names, trademarks, or service marks
 * which are in The Program if any.
 *
 * Licensee must indemnify licensors and authors for any liability that these
 * contractual assumptions impose on licensors and authors.
 *
 * To the extent this program is licensed as part of the Commercial versions of
 * Teragrep, the applicable Commercial License may apply to this file if you as
 * a licensee so wish it.
 */
package com.teragrep.nlf_01;

import com.teragrep.akv_01.event.ParsedEvent;
import com.teragrep.akv_01.plugin.Plugin;
import com.teragrep.akv_01.plugin.PluginException;
import com.teragrep.nlf_01.types.*;
import com.teragrep.nlf_01.util.EnvironmentSource;
import com.teragrep.nlf_01.util.RealHostname;
import com.teragrep.nlf_01.util.Sourceable;
import com.teragrep.rlo_14.SyslogMessage;
import jakarta.json.JsonException;
import jakarta.json.JsonObject;
import jakarta.json.JsonStructure;
import jakarta.json.JsonValue;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

public final class NLFPlugin implements Plugin {

    private final Sourceable source;

    public NLFPlugin() {
        this(new EnvironmentSource());
    }

    public NLFPlugin(final Sourceable source) {
        this.source = source;
    }

    @Override
    public List<SyslogMessage> syslogMessage(final ParsedEvent parsedEvent) throws PluginException {
        final List<EventType> eventTypes = new ArrayList<>();
        final List<SyslogMessage> syslogMessages = new ArrayList<>();
        final String containerLogAppNameKey = source.source("containerlog.appname.annotation");
        final String containerLogHostnameKey = source.source("containerlog.hostname.annotation");
        final String syslogExpectedProcessName = source.source("syslogtype.processname");
        final String realHostname = new RealHostname("localhost").hostname();
        final String componentNameForPartitions = source.source("component.name");

        if (!parsedEvent.isJsonStructure()) {
            // non-applicable
            throw new PluginException(new JsonException("Event was not a JSON structure"));
        }

        final JsonStructure json = parsedEvent.asJsonStructure();
        // Check if main structure is JsonObject
        if (!json.getValueType().equals(JsonValue.ValueType.OBJECT)) {
            throw new PluginException(new JsonException("Event was not a JSON object"));
        }

        final JsonObject jsonObject = parsedEvent.asJsonStructure().asJsonObject();
        if (
            jsonObject.containsKey("Type") && jsonObject.get("Type").getValueType().equals(JsonValue.ValueType.STRING)
        ) {
            final String type = jsonObject.getString("Type");
            if (
                Set
                        .of("ADFActivityRun", "ADFPipelineRun", "ADFSandboxActivityRun", "ADFSandboxPipelineRun")
                        .contains(type)
            ) {
                eventTypes.add(new ADFPipelineNameType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("AppEvents".equals(type)) {
                eventTypes.add(new AppEventsType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if (
                Set
                        .of("AppServiceConsoleLogs", "AZKVAuditLogs", "AZKVPolicyEvaluationDetailsLogs", "LAQueryLogs")
                        .contains(type)
            ) {
                eventTypes.add(new DefaultEventType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if (
                Set
                        .of(
                                "AppAvailabilityResults", "AppBrowserTimings", "AppDependencies", "AppExceptions",
                                "AppMetrics", "AppPageViews", "AppPerformanceCounters", "AppRequests", "AppTraces"
                        )
                        .contains(type)
            ) {
                eventTypes.add(new AppInsightType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("AzureActivity".equals(type)) {
                eventTypes.add(new AzureActivityType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("AzureDiagnostics".equals(type)) {
                eventTypes.add(new AzureDiagnosticsType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if (Set.of("ContainerAppConsoleLogs", "ContainerAppSystemLogs").contains(type)) {
                eventTypes.add(new ContainerAppLogsType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("DataverseActivity".equals(type)) {
                eventTypes.add(new DataverseActivityType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("Event".equals(type)) {
                eventTypes.add(new WindowsEventType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("FunctionAppLogs".equals(type)) {
                eventTypes.add(new FunctionAppLogsType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("KubeEvents".equals(type)) {
                eventTypes.add(new KubeEventsType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("LogicAppWorkflowRuntime".equals(type)) {
                eventTypes.add(new LogicAppWorkflowRuntimeType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("Perf".equals(type)) {
                eventTypes.add(new PerfType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("PGSQLServerLogs".equals(type)) {
                eventTypes.add(new PGSQLServerLogsType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("PowerAutomateActivity".equals(type)) {
                eventTypes.add(new PowerAutomateActivityType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if (Set.of("PowerBIDatasetsTenant", "PowerBIDatasetsWorkspace").contains(type)) {
                eventTypes.add(new PowerBIDatasetsType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("PowerPlatformAdminActivity".equals(type)) {
                eventTypes
                        .add(new PowerPlatformAdminActivityType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if (
                Set.of("StorageBlobLogs", "StorageFileLogs", "StorageQueueLogs", "StorageTableLogs").contains(type)
            ) {
                eventTypes.add(new StorageType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if (type.startsWith("Databricks")) {
                eventTypes.add(new DefaultEventType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if (type.endsWith("AuditLogs_CL")) {
                eventTypes.add(new AuditLogsCLType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if (type.endsWith("fluent_audit_log_events_CL")) {
                eventTypes.add(new CCType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if (type.endsWith("_CL")) {
                eventTypes.add(new CLType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("ContainerLogV2".equals(type)) {
                if (
                    jsonObject.containsKey("PodNamespace")
                            && "aks-istio-ingress".equals(jsonObject.getString("PodNamespace"))
                ) {
                    eventTypes
                            .add(new IstioIngressContainerType(parsedEvent, realHostname, componentNameForPartitions));
                }
                else {
                    eventTypes
                            .add(
                                    new ContainerType(
                                            parsedEvent,
                                            containerLogHostnameKey,
                                            containerLogAppNameKey,
                                            realHostname,
                                            componentNameForPartitions
                                    )
                            );
                }
            }
            else if ("Syslog".equals(type)) {
                eventTypes
                        .add(
                                new SyslogType(
                                        parsedEvent,
                                        syslogExpectedProcessName,
                                        realHostname,
                                        componentNameForPartitions
                                )
                        );
            }
        }
        else if (
            jsonObject.containsKey("AppType")
                    && jsonObject.get("AppType").getValueType().equals(JsonValue.ValueType.STRING)
        ) {
            if ("PostgreSQL".equals(jsonObject.getString("AppType"))) {
                eventTypes.add(new PostgreSQLType(parsedEvent, realHostname, componentNameForPartitions));
            }
        }
        else if (
            jsonObject.containsKey("category")
                    && jsonObject.get("category").getValueType().equals(JsonValue.ValueType.STRING)
        ) {
            final String category = jsonObject.getString("category");

            if (
                Set.of("ActivityRuns", "PipelineRuns", "SandboxActivityRuns", "SandboxPipelineRuns").contains(category)
            ) {
                eventTypes
                        .add(new ADFPipelineNameTypeWithCategory(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if ("SQLSecurityAuditEvents".equals(category)) {
                eventTypes.add(new SQLSecurityAuditEventsType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if (Set.of("ContainerAppConsoleLogs", "ContainerAppSystemLogs").contains(category)) {
                eventTypes
                        .add(new ContainerAppLogsWithCategoryType(parsedEvent, realHostname, componentNameForPartitions));
            }
            else if (
                jsonObject.containsKey("resourceId") && jsonObject
                        .get("resourceId")
                        .getValueType()
                        .equals(JsonValue.ValueType.STRING)
                        && jsonObject.getString("resourceId").contains("MICROSOFT.DATABRICKS")
            ) {
                eventTypes.add(new DefaultEventTypeWithCategory(parsedEvent, realHostname, componentNameForPartitions));
            }
        }

        if (eventTypes.isEmpty()) {
            throw new PluginException(
                    new IllegalArgumentException("Event was not of expected log format or type was not found")
            );
        }

        for (final EventType eventType : eventTypes) {
            final SyslogMessage syslogMessage = new SyslogMessage()
                    .withFacility(eventType.facility())
                    .withSeverity(eventType.severity())
                    .withTimestamp(eventType.timestamp())
                    .withAppName(eventType.appName())
                    .withHostname(eventType.hostname())
                    .withMsgId(eventType.msgId())
                    .withMsg(eventType.msg());
            syslogMessage.setSDElements(eventType.sdElements());
            syslogMessages.add(syslogMessage);
        }

        return syslogMessages;
    }
}

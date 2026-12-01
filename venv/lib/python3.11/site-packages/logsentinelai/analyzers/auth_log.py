from pydantic import BaseModel, Field
from enum import Enum
from typing import Optional
from ..core.prompts import get_auth_log_prompt
from ..core.commons import (
    run_generic_batch_analysis,
    run_generic_realtime_analysis,
    create_argument_parser,
    handle_ssh_arguments
)

class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class AuthAttackType(str, Enum):
    SSH_BRUTE_FORCE = "SSH_BRUTE_FORCE"
    FAILED_PASSWORD = "FAILED_PASSWORD"
    UNAUTHORIZED_ROOT = "UNAUTHORIZED_ROOT"
    INVALID_USER = "INVALID_USER"
    SUCCESSFUL_LOGIN = "SUCCESSFUL_LOGIN"
    UNKNOWN = "UNKNOWN"

class SecurityEvent(BaseModel):
    event_type: str = Field(description="Security event type")
    severity: SeverityLevel
    related_logs: list[str] = Field(min_length=1, description="Exact unmodified auth log lines triggering this event")
    description: str = Field(description="Detailed event description")
    confidence_score: float = Field(ge=0.0, le=1.0, description="Confidence level (0.0-1.0)")
    source_ips: list[str] = Field(description="List of source IP addresses identified")
    target_user: Optional[str] = Field(description="Target username if applicable")
    attack_patterns: list[AuthAttackType] = Field(description="Detected authentication attack patterns")
    recommended_actions: list[str] = Field(description="Recommended remediation steps")
    requires_human_review: bool

class Statistics(BaseModel):
    total_log_entries: int = Field(description="Total number of log lines processed")
    unique_ips: int = Field(description="Number of unique source IPs")
    failed_attempts_count: int = Field(description="Total failed authentication attempts")

class LogAnalysis(BaseModel):
    summary: str = Field(description="Overall analysis summary of authentication traffic")
    events: list[SecurityEvent] = Field(min_length=1, description="List of detected security events")
    statistics: Statistics
    highest_severity: Optional[SeverityLevel]
    requires_immediate_attention: bool

def main():
    parser = create_argument_parser('Linux Auth Log Analysis')
    args = parser.parse_args()
    
    from ..core.commons import setup_logger
    logger = setup_logger(__name__)
    
    try:
        ssh_config = handle_ssh_arguments(args)
        remote_mode = "ssh" if ssh_config else "local"
        
        logger.info(f"Starting Auth Log Analysis (mode: {args.mode}, path: {args.log_path})")
        
        if args.mode == 'realtime':
            run_generic_realtime_analysis(
                log_type="auth_log",
                analysis_schema_class=LogAnalysis,
                prompt_template=get_auth_log_prompt(),
                analysis_title="Linux Auth Log Analysis",
                log_path=args.log_path,
                chunk_size=args.chunk_size,
                ssh_config=ssh_config
            )
        else:
            run_generic_batch_analysis(
                log_type="auth_log",
                analysis_schema_class=LogAnalysis,
                prompt_template=get_auth_log_prompt(),
                analysis_title="Linux Auth Log Analysis",
                log_path=args.log_path,
                chunk_size=args.chunk_size,
                ssh_config=ssh_config
            )
    except KeyboardInterrupt:
        print("\nAnalysis interrupted by user")
        return 0
    except Exception as e:
        print(f"ERROR: Unexpected error: {e}")
        return 1

if __name__ == "__main__":
    main()

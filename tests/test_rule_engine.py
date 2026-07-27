import asyncio
import pytest
import yaml
from pathlib import Path

from ids.engine.dispatcher import EventDispatcher
from ids.models.events import Event, Severity
from ids.engine.rules import RuleEngine

@pytest.mark.asyncio
async def test_rule_engine_matching(tmp_path: Path):
    """
    Test that the Rule Engine correctly loads YAML files and escalates matching events.
    """
    dispatcher = EventDispatcher()
    
    # 1. Setup a temporary rules directory and YAML file
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    
    rule_file = rules_dir / "test_rule.yaml"
    test_rule = {
        "name": "Suspicious Root Activity",
        "severity": "CRITICAL",
        "conditions": {
            "user": "root",
            "event_type": "ROOT_LOGIN"
        },
        "action": "alert"
    }
    
    with open(rule_file, "w") as f:
        yaml.dump(test_rule, f)
        
    # 2. Track emitted events
    emitted_events = []
    async def event_catcher(event: Event):
        emitted_events.append(event)
        
    dispatcher.subscribe(event_catcher)
    await dispatcher.start()
    
    # 3. Initialize the Rule Engine pointing to our temp directory
    rule_engine = RuleEngine(dispatcher, rules_dir=str(rules_dir))
    
    assert len(rule_engine.rules) == 1
    assert rule_engine.rules[0]["name"] == "Suspicious Root Activity"
    
    # 4. Fire an event that SHOULD match the rule
    matching_event = Event(
        module="SyslogMonitor",
        event_type="ROOT_LOGIN",
        details="Root login via SSH",
        severity=Severity.INFO,
        user="root"
    )
    
    # 5. Fire an event that SHOULD NOT match (wrong user)
    non_matching_event = Event(
        module="SyslogMonitor",
        event_type="ROOT_LOGIN",
        details="Admin login via SSH",
        severity=Severity.INFO,
        user="admin"
    )
    
    await dispatcher.publish(matching_event)
    await dispatcher.publish(non_matching_event)
    
    # Allow async processing
    await asyncio.sleep(0.1)
    await dispatcher.stop()
    
    # 6. Assertions
    # We expect 3 total events in the catcher: The 2 originals we fired, PLUS 1 RULE_MATCH event.
    assert len(emitted_events) == 3
    
    rule_match_events = [e for e in emitted_events if e.event_type == "RULE_MATCH"]
    
    assert len(rule_match_events) == 1
    escalated = rule_match_events[0]
    assert escalated.module == "RuleEngine"
    assert escalated.severity == Severity.CRITICAL
    assert "Suspicious Root Activity" in escalated.details
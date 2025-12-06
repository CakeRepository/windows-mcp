
import asyncio
from unittest.mock import patch
import pytest
import windows_mcp_server

# Mock the module-level ps_invoke function
@patch('windows_mcp_server.ps_invoke')
def test_list_services_command(mock_ps_invoke):
    mock_ps_invoke.return_value = (0, "Mock Output", "")
    asyncio.run(windows_mcp_server.list_services(filter="MyService"))
    args, _ = mock_ps_invoke.call_args
    command = args[0]
    # Check that it uses single quotes now
    assert "Get-Service -Name 'MyService'" in command

@patch('windows_mcp_server.ps_invoke')
def test_list_processes_filtered(mock_ps_invoke):
    mock_ps_invoke.return_value = (0, "Mock Output", "")
    asyncio.run(windows_mcp_server.list_processes(name_filter="chrome"))
    args, _ = mock_ps_invoke.call_args
    command = args[0]
    assert "Get-Process -Name 'chrome'" in command

@patch('windows_mcp_server.ps_invoke')
def test_get_env_all(mock_ps_invoke):
    mock_ps_invoke.return_value = (0, "Mock Output", "")
    asyncio.run(windows_mcp_server.get_env())
    args, _ = mock_ps_invoke.call_args
    command = args[0]
    assert 'Get-ChildItem Env:' in command

@patch('windows_mcp_server.ps_invoke')
def test_get_env_single(mock_ps_invoke):
    mock_ps_invoke.return_value = (0, "Mock Output", "")
    asyncio.run(windows_mcp_server.get_env(key="PATH"))
    args, _ = mock_ps_invoke.call_args
    command = args[0]
    # Check for the corrected implementation
    assert "Get-Content -Path 'Env:\\PATH'" in command

@patch('windows_mcp_server.ps_invoke')
def test_read_file(mock_ps_invoke):
    mock_ps_invoke.return_value = (0, "Mock Output", "")
    # Use absolute path for test
    path = "/tmp/test.txt"
    asyncio.run(windows_mcp_server.read_file(path=path))
    args, _ = mock_ps_invoke.call_args
    command = args[0]
    assert f"Get-Content -Path '{path}' -Raw" in command

@patch('windows_mcp_server.ps_invoke')
def test_search_files(mock_ps_invoke):
    mock_ps_invoke.return_value = (0, "Mock Output", "")
    path = "/tmp/test.txt"
    pattern = "ERROR"
    asyncio.run(windows_mcp_server.search_files(path=path, pattern=pattern))
    args, _ = mock_ps_invoke.call_args
    command = args[0]
    assert f"Select-String -Path '{path}' -Pattern '{pattern}'" in command

@patch('windows_mcp_server.ps_invoke')
def test_injection_prevention(mock_ps_invoke):
    mock_ps_invoke.return_value = (0, "Mock Output", "")
    # Attempt injection
    malicious_input = "foo'; Start-Process calc; '"
    asyncio.run(windows_mcp_server.get_env(key=malicious_input))
    args, _ = mock_ps_invoke.call_args
    command = args[0]
    # Expect the single quote to be escaped as ''
    expected_key = "foo''; Start-Process calc; ''"
    # Adjusted expectation for Get-Content
    assert f"Get-Content -Path 'Env:\\{expected_key}'" in command

if __name__ == "__main__":
    try:
        test_list_services_command()
        test_list_processes_filtered()
        test_get_env_all()
        test_get_env_single()
        test_read_file()
        test_search_files()
        test_injection_prevention()
        print("All tests passed")
    except Exception as e:
        print(f"Tests failed: {e}")
        import traceback
        traceback.print_exc()

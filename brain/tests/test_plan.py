import asyncio
import unittest

from brain.plan import STEPS, PlanTracker


class PlanTests(unittest.TestCase):
    def run_steps(self, steps):
        events = []

        async def emit(e):
            events.append(e)

        async def go():
            plan = PlanTracker(emit)
            for step, status in steps:
                await plan.set(step, status)
            return plan

        return asyncio.run(go()), events

    def test_steps_tick_off_in_order(self):
        _plan, events = self.run_steps([("Read change", "in_progress"), ("Classify", "in_progress")])
        self.assertTrue(all(e["type"] == "plan" for e in events))
        last = {e["content"]: e["status"] for e in events[-1]["entries"]}
        self.assertEqual(last["Read change"], "completed")
        self.assertEqual(last["Classify"], "in_progress")
        self.assertEqual(last["Validate"], "pending")

    def test_skipped_steps_are_closed(self):
        plan, _ = self.run_steps([("Classify", "in_progress"), ("Validate", "in_progress")])
        self.assertEqual(plan.status["Investigate"], "completed")

    def test_finish_completes_everything(self):
        plan, _ = self.run_steps([("Read change", "in_progress")])
        asyncio.run(plan.finish())
        self.assertEqual(set(plan.status.values()), {"completed"})
        self.assertEqual(tuple(plan.status), STEPS)


if __name__ == "__main__":
    unittest.main()

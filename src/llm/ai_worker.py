import queue
import threading


class AIAnalysisWorker:
    """
    Background worker for CyberSentinel-AI.

    Security alerts are placed into a queue.
    The worker processes them independently so
    the detection pipeline does not wait for Ollama.

    The wait_for_completion() method can be used at
    the end of a test to make sure queued AI analysis
    finishes before the program exits.
    """

    def __init__(self, security_analyst):
        self.security_analyst = security_analyst
        self.queue = queue.Queue()

        self.worker_thread = threading.Thread(
            target=self._worker_loop,
            daemon=True
        )

        self.worker_thread.start()

        print("🤖 Background AI worker started.")

    def submit(self, incident):
        self.queue.put(incident)

        print(
            "📥 AI analysis queued "
            f"(queue size: {self.queue.qsize()})"
        )

    def _worker_loop(self):
        while True:
            incident = self.queue.get()

            try:
                print("\n🤖 AI analyst processing queued incident...")

                analysis = self.security_analyst.analyze_incident(
                    incident
                )

                print("\n🧠 AI SECURITY ANALYSIS")
                print("=" * 55)
                print(analysis)
                print("=" * 55)

            except Exception as error:
                print("\n⚠️ AI analyst error:")
                print(error)

            finally:
                self.queue.task_done()

                print("\n✅ AI worker finished incident.")

    def pending_jobs(self):
        return self.queue.qsize()

    def wait_for_completion(self):
        """
        Wait until all submitted AI jobs have finished.
        """

        print("\n⏳ Waiting for AI analysis to finish...")

        self.queue.join()

        print("✅ All queued AI analysis completed.")